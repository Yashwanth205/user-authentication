package user_authentication.dto;

import java.time.Instant;
import user_authentication.entity.User;

public record RegisterResponse(
        Long id,
        String username,
        String email,
        Instant createdAt
) {

    public static RegisterResponse from(User user) {
        return new RegisterResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getCreatedAt()
        );
    }
}
