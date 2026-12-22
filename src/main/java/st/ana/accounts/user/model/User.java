package st.ana.accounts.user.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.Set;

@Entity
@Table(name = "users")
@Builder
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id
    private Long id; // 아이디

    @Column(unique = true)
    private String handle; // 핸들 (NULL이라면 MEMBER가 아님)

    @Column(unique = true)
    private String googleId; // 구글 연동

    @Column(unique = true)
    private String email; // 이메일 (개인 이메일 등록 가능; NULLABLE)

    @Column(nullable = false)
    private int generation; // 기수 (-1이라면 MEMBER가 아님)

    @Column(nullable = false)
    private String name; // 실명

    @Column(name = "phone_number")
    private String phoneNumber; // 전번 (NULL이라면 MEMBER가 아님)

    @Nullable
    private String password; // password가 null일시에는 구글으로만 로그인 가능.

    private Set<String> roles;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;
}
