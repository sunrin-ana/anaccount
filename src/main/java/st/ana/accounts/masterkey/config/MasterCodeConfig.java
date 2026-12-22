package st.ana.accounts.masterkey.config;

import dev.samstevens.totp.code.CodeGenerator;
import dev.samstevens.totp.code.CodeVerifier;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.time.TimeProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Instant;

@Configuration
public class MasterCodeConfig {

    /** AMS의 마스터키 기반 OTP 기준 시각(2011-01-01) 오프셋(초). */
    private static final long ANA_EPOCH_OFFSET_SECONDS = 1293807600L;

    /**
     * AMS의 마스터키 기반 OTP는 2011년 1월 1일을 기준으로 합니다.
     * 따라서 현재 시각에서 기준 시각을 뺀 시간을 사용합니다.
     *
     * @return AnA 주체 시간 (sec)
     */
    @Bean
    public TimeProvider timeProvider() {
        return () -> Instant.now().getEpochSecond() - ANA_EPOCH_OFFSET_SECONDS;
    }

    /**
     * 마스터코드 생성에 사용할 {@link CodeGenerator} 빈.
     */
    @Bean
    public CodeGenerator codeGenerator() {
        return new DefaultCodeGenerator();
    }

    /**
     * 마스터코드 검증에 사용할 {@link CodeVerifier} 빈.
     */
    @Bean
    public CodeVerifier codeVerifier() {
        return new DefaultCodeVerifier(codeGenerator(), timeProvider());
    }
}
