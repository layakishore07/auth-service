package com.example.authservice.kafka;

import com.example.authservice.dto.AuthRequest;
import com.example.authservice.dto.AuthResponse;
import com.example.authservice.service.AuthService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Slf4j
@Component
@RequiredArgsConstructor
public class AuthKafkaConsumer {

    private final AuthService authService;
    private final AuthKafkaProducer authKafkaProducer;

    @KafkaListener(
            topics = "${app.kafka.topics.auth-request}",
            groupId = "${spring.kafka.consumer.group-id}"
    )
    public void consumeAuthRequest(AuthRequest request) {
        if (request == null) {
            log.warn("Received null authentication request payload");
            return;
        }

        String requestId = request.getRequestId();
        String username = request.getUsername();

        log.info("Received auth request for requestId={}, username={}", requestId, username);

        if (!StringUtils.hasText(requestId)) {
            authKafkaProducer.sendAuthResponse(AuthResponse.builder()
                    .requestId(requestId)
                    .username(username)
                    .authenticated(false)
                    .message("requestId is required")
                    .build());
            return;
        }

        try {
            AuthResponse response = authService.authenticate(requestId, username, request.getEmail(), request.getPassword());
            authKafkaProducer.sendAuthResponse(response);
        } catch (Exception ex) {
            log.error("Error processing auth request for requestId={}: {}", requestId, ex.getMessage());
            authKafkaProducer.sendAuthResponse(AuthResponse.builder()
                    .requestId(requestId)
                    .username(username)
                    .authenticated(false)
                    .message("Authentication processing error")
                    .build());
        }
    }
}
