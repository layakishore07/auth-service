package com.example.authservice.service;

import com.example.authservice.document.Otp;
import com.example.authservice.document.User;
import com.example.authservice.dto.AuthResponse;
import com.example.authservice.dto.RegisterRequest;
import com.example.authservice.repository.OtpRepository;
import com.example.authservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final OtpRepository otpRepository;
    private final SecureRandom  secureRandom =  new SecureRandom();
    private final EmailService emailService;

    public void register(RegisterRequest request) {

        String name =  request.getName().trim();
        String email = request.getEmail().trim();

        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("Username already exists");
        }

        User user = User.builder()
                .name(name)
                .email(email)
                .password(passwordEncoder.encode(request.getPassword()))
                .emailVerified(false)
                .enabled(false)
                .build();

        try {
            userRepository.save(user);
            log.info("Registered new user: {}", email);
        } catch (DuplicateKeyException ex) {
            throw new IllegalArgumentException("Username already exists");
        }

        sendVerificationOtp(email);
    }


    public String generateOtp() {
        int otp = secureRandom.nextInt(900000) + 100000;
        return String.valueOf(otp);
    }

    private String saveOtp(String email) {
        otpRepository.deleteByEmail(email);

        String otpValue = generateOtp();

        Otp otp = Otp.builder()
                .email(email)
                .otp(passwordEncoder.encode(otpValue))
                .expiryTime(Instant.now().plus(7, ChronoUnit.MINUTES))
                .attempts(0)
                .build();
        otpRepository.save(otp);
        log.info("Registration initiated for email: {}", email);

        return otpValue;
    }

    public void sendVerificationOtp(String email) {
        String otpValue = saveOtp(email);

        emailService.sendOtpEmail(email, otpValue);
    }

    public void testEmail(String email) {
        emailService.sendOtpEmail(email, "123456");
    }

    public AuthResponse authenticate(String requestId, String username, String email, String rawPassword) {
        if (!StringUtils.hasText(username) || !StringUtils.hasText(rawPassword)) {
            return AuthResponse.builder()
                    .requestId(requestId)
                    .username(username)
                    .email(email)
                    .authenticated(false)
                    .message("Username and password are required")
                    .build();
        }

        String normalizedUsername = username.trim();
        User user = userRepository.findByEmail(normalizedUsername).orElse(null);

        if (user == null) {
            return AuthResponse.builder()
                    .requestId(requestId)
                    .username(normalizedUsername)
                    .authenticated(false)
                    .message("Invalid username or password")
                    .build();
        }

        if (!Boolean.TRUE.equals(user.getEnabled())) {
            return AuthResponse.builder()
                    .requestId(requestId)
                    .username(normalizedUsername)
                    .authenticated(false)
                    .message("User account is disabled")
                    .build();
        }

        if (!passwordEncoder.matches(rawPassword, user.getPassword())) {
            return AuthResponse.builder()
                    .requestId(requestId)
                    .username(normalizedUsername)
                    .authenticated(false)
                    .message("Invalid username or password")
                    .build();
        }

        return AuthResponse.builder()
                .requestId(requestId)
                .username(normalizedUsername)
                .authenticated(true)
                .message("Authentication successful")
                .build();
    }
}
