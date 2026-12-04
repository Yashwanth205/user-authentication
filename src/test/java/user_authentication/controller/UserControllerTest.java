package user_authentication.controller;

import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import user_authentication.config.SecurityConfig;
import user_authentication.dto.UserProfileResponse;
import user_authentication.service.AuthService;

@WebMvcTest(UserController.class)
@Import({SecurityConfig.class, GlobalExceptionHandler.class})
class UserControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private UserDetailsService userDetailsService;

    @Test
    void getCurrentUserReturnsUnauthorizedWhenNotAuthenticated() throws Exception {
        mockMvc.perform(get("/api/users/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getCurrentUserReturnsUnauthorizedWhenBasicPasswordIsIncorrect() throws Exception {
        String encodedPassword = passwordEncoder.encode("correct-password");
        when(userDetailsService.loadUserByUsername("alice@example.com"))
                .thenReturn(new User("alice@example.com", encodedPassword, Collections.emptyList()));

        mockMvc.perform(get("/api/users/me")
                        .with(httpBasic("alice@example.com", "wrong-password")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getCurrentUserReturnsProfileWithoutPasswordWhenAuthenticated() throws Exception {
        String encodedPassword = passwordEncoder.encode("password123");
        when(userDetailsService.loadUserByUsername("alice@example.com"))
                .thenReturn(new User("alice@example.com", encodedPassword, Collections.emptyList()));
        when(authService.getCurrentUser("alice@example.com"))
                .thenReturn(new UserProfileResponse(
                        1L,
                        "alice",
                        "alice@example.com",
                        Instant.parse("2026-12-04T09:00:00Z")
                ));

        mockMvc.perform(get("/api/users/me")
                        .with(httpBasic("alice@example.com", "password123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(1))
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.email").value("alice@example.com"))
                .andExpect(jsonPath("$.createdAt").value("2026-12-04T09:00:00Z"))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void getCurrentUserReturnsNotFoundWhenPrincipalMissingInDatabase() throws Exception {
        String encodedPassword = passwordEncoder.encode("password123");
        when(userDetailsService.loadUserByUsername("alice@example.com"))
                .thenReturn(new User("alice@example.com", encodedPassword, Collections.emptyList()));
        when(authService.getCurrentUser("alice@example.com"))
                .thenThrow(new UsernameNotFoundException("Authenticated user not found"));

        mockMvc.perform(get("/api/users/me")
                        .with(httpBasic("alice@example.com", "password123")))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.message").value("Authenticated user not found"));
    }
}
