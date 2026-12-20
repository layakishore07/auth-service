package com.example.authservice.service;

import com.example.authservice.document.User;
import com.example.authservice.dto.AuthResponse;
import com.example.authservice.dto.RegisterRequest;
import com.example.authservice.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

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

    @Test
    void registerSavesUserWithEncryptedPassword() {
        when(userRepository.existsByUsername("testuser")).thenReturn(false);

        authService.register(new RegisterRequest("testuser", "password123"));

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());

        User saved = userCaptor.getValue();
        assertThat(saved.getUsername()).isEqualTo("testuser");
        assertThat(saved.getEnabled()).isTrue();
        assertThat(saved.getPassword()).isNotEqualTo("password123");
        assertThat(passwordEncoder.matches("password123", saved.getPassword())).isTrue();
    }

    @Test
    void registerRejectsDuplicateUsername() {
        when(userRepository.existsByUsername("testuser")).thenReturn(true);

        assertThatThrownBy(() -> authService.register(new RegisterRequest("testuser", "password123")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Username already exists");

        verify(userRepository, never()).save(any());
    }

    @Test
    void authenticateReturnsSuccessForValidCredentials() {
        User user = User.builder()
                .id("1")
                .username("testuser")
                .password(passwordEncoder.encode("password123"))
                .enabled(true)
                .build();
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));

        AuthResponse response = authService.authenticate("req-1", "testuser", "password123");

        assertThat(response.getRequestId()).isEqualTo("req-1");
        assertThat(response.getUsername()).isEqualTo("testuser");
        assertThat(response.isAuthenticated()).isTrue();
        assertThat(response.getMessage()).isEqualTo("Authentication successful");
    }

    @Test
    void authenticateReturnsFailureForWrongPassword() {
        User user = User.builder()
                .id("1")
                .username("testuser")
                .password(passwordEncoder.encode("password123"))
                .enabled(true)
                .build();
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));

        AuthResponse response = authService.authenticate("req-2", "testuser", "wrongpass");

        assertThat(response.getRequestId()).isEqualTo("req-2");
        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("Invalid username or password");
    }

    @Test
    void authenticateReturnsFailureForDisabledUser() {
        User user = User.builder()
                .id("1")
                .username("testuser")
                .password(passwordEncoder.encode("password123"))
                .enabled(false)
                .build();
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));

        AuthResponse response = authService.authenticate("req-3", "testuser", "password123");

        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("User account is disabled");
    }
}
