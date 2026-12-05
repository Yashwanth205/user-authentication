
package user_authentication.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import user_authentication.dto.LoginRequest;
import user_authentication.dto.LoginResponse;
import user_authentication.dto.RegisterRequest;
import user_authentication.dto.RegisterResponse;
import user_authentication.dto.UserProfileResponse;
import user_authentication.entity.User;
import user_authentication.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    private PasswordEncoder passwordEncoder;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder();
        authService = new AuthService(userRepository, passwordEncoder);
    }

    // TEST 1: Successful registration and password hashing
    @Test
    void registerHashesPasswordAndSavesNormalizedUser() {

        RegisterRequest request = new RegisterRequest(
                "  alice  ",
                "  Alice@Example.COM ",
                "secret123"
        );

        when(userRepository.existsByUsername("alice")).thenReturn(false);
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(false);
        when(userRepository.save(any(User.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        RegisterResponse response = authService.register(request);

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());

        User savedUser = userCaptor.getValue();

        assertThat(savedUser.getUsername()).isEqualTo("alice");
        assertThat(savedUser.getEmail()).isEqualTo("alice@example.com");
        assertThat(savedUser.getPassword()).isNotEqualTo("secret123");
        assertThat(passwordEncoder.matches("secret123", savedUser.getPassword())).isTrue();

        assertThat(response.username()).isEqualTo("alice");
        assertThat(response.email()).isEqualTo("alice@example.com");
    }

    // TEST 2: Registration with an existing username
    @Test
    void registerThrowsWhenUsernameAlreadyExists() {

        RegisterRequest request = new RegisterRequest(
                "alice",
                "alice@example.com",
                "secret123"
        );

        when(userRepository.existsByUsername("alice")).thenReturn(true);

        assertThatThrownBy(() -> authService.register(request))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessage("Username is already taken");

        verify(userRepository, never()).save(any());
    }

    // TEST 3: Registration with an existing email
    @Test
    void registerThrowsWhenEmailAlreadyExists() {

        RegisterRequest request = new RegisterRequest(
                "alice",
                "alice@example.com",
                "secret123"
        );

        when(userRepository.existsByUsername("alice")).thenReturn(false);
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(true);

        assertThatThrownBy(() -> authService.register(request))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessage("Email is already registered");

        verify(userRepository, never()).save(any());
    }

    // TEST 4: Login with valid credentials
    @Test
    void loginReturnsUserDetailsWhenCredentialsAreValid() {

        String encodedPassword = passwordEncoder.encode("secret123");

        User user = new User(
                "alice",
                "alice@example.com",
                encodedPassword
        );

        when(userRepository.findByEmail("alice@example.com"))
                .thenReturn(Optional.of(user));

        LoginResponse response = authService.login(
                new LoginRequest("  Alice@Example.COM ", "secret123")
        );

        assertThat(response.message()).isEqualTo("Login successful");
        assertThat(response.user().username()).isEqualTo("alice");
        assertThat(response.user().email()).isEqualTo("alice@example.com");
    }

    // TEST 5: Login with an email that does not exist
    @Test
    void loginThrowsWhenEmailDoesNotExist() {

        when(userRepository.findByEmail("unknown@example.com"))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login(
                new LoginRequest("unknown@example.com", "secret123")
        ))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid email or password");
    }

    // TEST 6: Login with an incorrect password
    @Test
    void loginThrowsWhenPasswordIsIncorrect() {

        String encodedPassword = passwordEncoder.encode("secret123");

        User user = new User(
                "alice",
                "alice@example.com",
                encodedPassword
        );

        when(userRepository.findByEmail("alice@example.com"))
                .thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.login(
                new LoginRequest("alice@example.com", "wrongpass")
        ))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid email or password");
    }

    // TEST 7: Retrieve current user profile
    @Test
    void getCurrentUserReturnsProfileByEmail() {

        User user = new User(
                "alice",
                "alice@example.com",
                "$2a$10$hashedPassword"
        );

        when(userRepository.findByEmailOrUsername(anyString())).thenCallRealMethod();
        when(userRepository.findByEmail("alice@example.com"))
                .thenReturn(Optional.of(user));

        UserProfileResponse profile =
                authService.getCurrentUser("  Alice@Example.COM ");

        assertThat(profile.username()).isEqualTo("alice");
        assertThat(profile.email()).isEqualTo("alice@example.com");
    }

    // TEST 8: Profile retrieval when user does not exist
    @Test
    void getCurrentUserThrowsWhenUserNotFound() {

        when(userRepository.findByEmailOrUsername(anyString())).thenCallRealMethod();
        when(userRepository.findByEmail("missing@example.com"))
                .thenReturn(Optional.empty());
        when(userRepository.findByUsername("missing@example.com"))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.getCurrentUser("missing@example.com"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("Authenticated user not found");
    }

    // TEST 9: Login should normalize email before repository lookup
    @Test
    void loginNormalizesEmailBeforeSearchingRepository() {

        String encodedPassword = passwordEncoder.encode("secret123");

        User user = new User(
                "alice",
                "alice@example.com",
                encodedPassword
        );

        when(userRepository.findByEmail("alice@example.com"))
                .thenReturn(Optional.of(user));

        LoginResponse response = authService.login(
                new LoginRequest("  ALICE@EXAMPLE.COM  ", "secret123")
        );

        assertThat(response.message()).isEqualTo("Login successful");

        verify(userRepository).findByEmail("alice@example.com");
    }
}
