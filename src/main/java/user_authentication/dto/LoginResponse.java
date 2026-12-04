package user_authentication.dto;

import java.time.Instant;
import user_authentication.entity.User;

public record LoginResponse(
        String message,
        UserSummary user
) {

    public record UserSummary(
            Long id,
            String username,
            String email,
            Instant createdAt
    ) {
    }

    public static LoginResponse from(User user) {
        return new LoginResponse(
                "Login successful",
                new UserSummary(
                        user.getId(),
                        user.getUsername(),
                        user.getEmail(),
                        user.getCreatedAt()
                )
        );
    }
}
