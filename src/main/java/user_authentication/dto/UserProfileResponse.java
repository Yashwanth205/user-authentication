package user_authentication.dto;

import java.time.Instant;
import user_authentication.entity.User;

public record UserProfileResponse(
        Long id,
        String username,
        String email,
        Instant createdAt
) {

    public static UserProfileResponse from(User user) {
        return new UserProfileResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getCreatedAt()
        );
    }
}
