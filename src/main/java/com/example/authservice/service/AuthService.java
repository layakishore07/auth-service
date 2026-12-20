package com.example.authservice.service;

import com.example.authservice.document.User;
import com.example.authservice.dto.AuthResponse;
import com.example.authservice.dto.RegisterRequest;
import com.example.authservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public void register(RegisterRequest request) {
        String username = request.getUsername().trim();

        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("Username already exists");
        }

        User user = User.builder()
                .username(username)
                .password(passwordEncoder.encode(request.getPassword()))
                .enabled(true)
                .build();

        try {
            userRepository.save(user);
            log.info("Registered new user: {}", username);
        } catch (DuplicateKeyException ex) {
            throw new IllegalArgumentException("Username already exists");
        }
    }

    public AuthResponse authenticate(String requestId, String username, String rawPassword) {
        if (!StringUtils.hasText(username) || !StringUtils.hasText(rawPassword)) {
            return AuthResponse.builder()
                    .requestId(requestId)
                    .username(username)
                    .authenticated(false)
                    .message("Username and password are required")
                    .build();
        }

        String normalizedUsername = username.trim();
        User user = userRepository.findByUsername(normalizedUsername).orElse(null);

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
