package st.ana.accounts.service.service;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import st.ana.accounts.service.model.RegisteredService;
import st.ana.accounts.service.repository.RegisteredServiceRepository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
public class ServiceCredentialService {

    private static final int CREDENTIAL_BYTES = 32;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern SERVICE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,100}$");
    private static final Pattern NAMESPACE_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,100}$");
    private static final int MAX_SERVICE_NAME_LENGTH = 200;

    private final RegisteredServiceRepository serviceRepository;

    /**
     * 원문 Credential을 검증하고 활성화된 서비스를 반환한다.
     * 비활성화된 서비스의 Credential은 인증에 사용할 수 없다.
     */
    @Transactional(readOnly = true)
    public Optional<RegisteredService> authenticate(String rawCredential) {
        if (rawCredential == null || rawCredential.isBlank()) {
            return Optional.empty();
        }
        return serviceRepository.findByCredentialHash(hash(rawCredential))
                .filter(RegisteredService::isEnabled);
    }

    @Transactional
    public IssuedService registerService(
            String serviceId, String serviceName, Set<String> namespaces, boolean enabled) {
        validateServiceId(serviceId);
        validateServiceName(serviceName);
        Set<String> validatedNamespaces = validateNamespaces(namespaces);
        if (serviceRepository.existsById(serviceId)) {
            throw new IllegalArgumentException("Service already exists: " + serviceId);
        }

        String credential = generateCredential();
        RegisteredService service = RegisteredService.builder()
                .serviceId(serviceId)
                .serviceName(serviceName)
                .credentialHash(hash(credential))
                .namespaces(validatedNamespaces)
                .enabled(enabled)
                .build();
        RegisteredService saved = serviceRepository.save(service);
        return new IssuedService(saved, credential);
    }

    @Transactional
    public IssuedService rotateCredential(String serviceId) {
        RegisteredService service = getService(serviceId);
        String credential = generateCredential();
        service.setCredentialHash(hash(credential));
        RegisteredService saved = serviceRepository.save(service);
        return new IssuedService(saved, credential);
    }

    @Transactional
    public RegisteredService updateService(
            String serviceId, String serviceName, Set<String> namespaces, Boolean enabled) {
        RegisteredService service = getService(serviceId);
        validateServiceName(serviceName);
        Set<String> validatedNamespaces = validateNamespaces(namespaces);
        service.setServiceName(serviceName);
        service.getNamespaces().clear();
        service.getNamespaces().addAll(validatedNamespaces);
        if (enabled != null) {
            service.setEnabled(enabled);
        }
        return serviceRepository.save(service);
    }

    @Transactional(readOnly = true)
    public RegisteredService getService(String serviceId) {
        return serviceRepository.findById(serviceId)
                .orElseThrow(() -> new IllegalArgumentException("Service not found: " + serviceId));
    }

    @Transactional(readOnly = true)
    public List<RegisteredService> listServices() {
        return serviceRepository.findAll();
    }

    @Transactional
    public void deleteService(String serviceId) {
        if (!serviceRepository.existsById(serviceId)) {
            throw new IllegalArgumentException("Service not found: " + serviceId);
        }
        serviceRepository.deleteById(serviceId);
    }

    public static String generateCredential() {
        byte[] bytes = new byte[CREDENTIAL_BYTES];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String hash(String credential) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(credential.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static void validateServiceId(String serviceId) {
        if (serviceId == null || !SERVICE_ID_PATTERN.matcher(serviceId).matches()) {
            throw new IllegalArgumentException("serviceId must be 1-100 characters of letters, digits, '_' or '-'");
        }
    }

    private static void validateServiceName(String serviceName) {
        if (serviceName == null || serviceName.isBlank()) {
            throw new IllegalArgumentException("serviceName cannot be blank");
        }
        if (serviceName.length() > MAX_SERVICE_NAME_LENGTH) {
            throw new IllegalArgumentException("serviceName cannot exceed 200 characters");
        }
    }

    private static Set<String> validateNamespaces(Set<String> namespaces) {
        if (namespaces == null) {
            throw new IllegalArgumentException("namespaces cannot be null");
        }
        Set<String> validated = new LinkedHashSet<>();
        for (String namespace : namespaces) {
            if (namespace == null || !NAMESPACE_PATTERN.matcher(namespace).matches()) {
                throw new IllegalArgumentException(
                        "namespace must be 1-100 characters of letters, digits, '_' or '-'");
            }
            validated.add(namespace);
        }
        return validated;
    }

    public record IssuedService(RegisteredService service, String credential) {}
}
