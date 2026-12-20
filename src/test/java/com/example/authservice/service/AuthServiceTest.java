package com.example.authservice.service;

import com.example.authservice.document.Otp;
import com.example.authservice.document.User;
import com.example.authservice.dto.AuthResponse;
import com.example.authservice.dto.RegisterRequest;
import com.example.authservice.repository.OtpRepository;
import com.example.authservice.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private OtpRepository otpRepository;

    @Mock
    private EmailService emailService;

    private PasswordEncoder passwordEncoder;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder();
        authService = new AuthService(userRepository, passwordEncoder, otpRepository, emailService);
    }

    @Test
    void registerSavesUserWithEncryptedPasswordAndUnverifiedDefaults() {
        when(userRepository.existsByEmail("testuser@example.com")).thenReturn(false);

        authService.register(new RegisterRequest("Test User", "testuser@example.com", "password123"));

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());

        User saved = userCaptor.getValue();
        assertThat(saved.getName()).isEqualTo("Test User");
        assertThat(saved.getEmail()).isEqualTo("testuser@example.com");
        assertThat(saved.getEmailVerified()).isFalse();
        assertThat(saved.getEnabled()).isFalse();
        assertThat(saved.getPassword()).isNotEqualTo("password123");
        assertThat(passwordEncoder.matches("password123", saved.getPassword())).isTrue();

        verify(otpRepository).deleteByEmail("testuser@example.com");
        ArgumentCaptor<Otp> otpCaptor = ArgumentCaptor.forClass(Otp.class);
        verify(otpRepository).save(otpCaptor.capture());
        ArgumentCaptor<String> rawOtpCaptor = ArgumentCaptor.forClass(String.class);
        verify(emailService).sendOtpEmail(eq("testuser@example.com"), rawOtpCaptor.capture());
        assertThat(passwordEncoder.matches(rawOtpCaptor.getValue(), otpCaptor.getValue().getOtp())).isTrue();
    }

    @Test
    void registerRejectsDuplicateEmail() {
        when(userRepository.existsByEmail("testuser@example.com")).thenReturn(true);

        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("Test User", "testuser@example.com", "password123")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Username already exists");

        verify(userRepository, never()).save(any());
        verifyNoInteractions(otpRepository, emailService);
    }

    @Test
    void generateOtpReturnsSixDigitNumericString() {
        String otp = authService.generateOtp();

        assertThat(otp).matches("\\d{6}");
    }

    @Test
    void sendVerificationOtpDeletesOldOtpSavesHashedOtpAndSendsEmail() {
        String email = "testuser@example.com";

        authService.sendVerificationOtp(email);

        verify(otpRepository).deleteByEmail(email);

        ArgumentCaptor<Otp> otpCaptor = ArgumentCaptor.forClass(Otp.class);
        verify(otpRepository).save(otpCaptor.capture());

        ArgumentCaptor<String> rawOtpCaptor = ArgumentCaptor.forClass(String.class);
        verify(emailService).sendOtpEmail(eq(email), rawOtpCaptor.capture());

        Otp savedOtp = otpCaptor.getValue();
        String sentRawOtp = rawOtpCaptor.getValue();

        assertThat(savedOtp.getEmail()).isEqualTo(email);
        assertThat(savedOtp.getAttempts()).isZero();
        assertThat(savedOtp.getExpiryTime()).isAfter(Instant.now());
        assertThat(sentRawOtp).matches("\\d{6}");
        assertThat(savedOtp.getOtp()).isNotEqualTo(sentRawOtp);
        assertThat(passwordEncoder.matches(sentRawOtp, savedOtp.getOtp())).isTrue();
    }

    @Test
    void authenticateReturnsSuccessForValidCredentials() {
        User user = User.builder()
                .id("1")
                .name("Test User")
                .email("testuser@example.com")
                .password(passwordEncoder.encode("password123"))
                .emailVerified(true)
                .enabled(true)
                .build();
        when(userRepository.findByEmail("testuser@example.com")).thenReturn(Optional.of(user));

        AuthResponse response = authService.authenticate(
                "req-1", "testuser@example.com", "testuser@example.com", "password123");

        assertThat(response.getRequestId()).isEqualTo("req-1");
        assertThat(response.getUsername()).isEqualTo("testuser@example.com");
        assertThat(response.isAuthenticated()).isTrue();
        assertThat(response.getMessage()).isEqualTo("Authentication successful");
    }

    @Test
    void authenticateReturnsFailureForWrongPassword() {
        User user = User.builder()
                .id("1")
                .name("Test User")
                .email("testuser@example.com")
                .password(passwordEncoder.encode("password123"))
                .emailVerified(true)
                .enabled(true)
                .build();
        when(userRepository.findByEmail("testuser@example.com")).thenReturn(Optional.of(user));

        AuthResponse response = authService.authenticate(
                "req-2", "testuser@example.com", "testuser@example.com", "wrongpass");

        assertThat(response.getRequestId()).isEqualTo("req-2");
        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("Invalid username or password");
    }

    @Test
    void authenticateReturnsFailureForDisabledUser() {
        User user = User.builder()
                .id("1")
                .name("Test User")
                .email("testuser@example.com")
                .password(passwordEncoder.encode("password123"))
                .emailVerified(false)
                .enabled(false)
                .build();
        when(userRepository.findByEmail("testuser@example.com")).thenReturn(Optional.of(user));

        AuthResponse response = authService.authenticate(
                "req-3", "testuser@example.com", "testuser@example.com", "password123");

        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("User account is disabled");
    }

    @Test
    void authenticateReturnsFailureWhenCredentialsMissing() {
        AuthResponse response = authService.authenticate("req-4", "", "testuser@example.com", "password123");

        assertThat(response.getRequestId()).isEqualTo("req-4");
        assertThat(response.getEmail()).isEqualTo("testuser@example.com");
        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("Username and password are required");
    }
}
