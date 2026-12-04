package user_authentication.repository;

import java.util.Locale;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import user_authentication.entity.User;

public interface UserRepository extends JpaRepository<User, Long> {

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);

    Optional<User> findByEmail(String email);

    Optional<User> findByUsername(String username);

    default Optional<User> findByEmailOrUsername(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            return Optional.empty();
        }
        String trimmed = identifier.trim();
        String normalizedEmail = trimmed.toLowerCase(Locale.ROOT);
        return findByEmail(normalizedEmail).or(() -> findByUsername(trimmed));
    }
}
