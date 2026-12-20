package com.example.authservice.kafka;

import com.example.authservice.dto.AuthResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class AuthKafkaProducer {

    private final KafkaTemplate<String, AuthResponse> kafkaTemplate;

    @Value("${app.kafka.topics.auth-response}")
    private String authResponseTopic;

    public void sendAuthResponse(AuthResponse response) {
        String key = response.getRequestId();
        kafkaTemplate.send(authResponseTopic, key, response)
                .whenComplete((result, ex) -> {
                    if (ex != null) {
                        log.error("Failed to publish auth response for requestId={}: {}",
                                response.getRequestId(), ex.getMessage());
                    } else {
                        log.info("Published auth response for requestId={}, username={}, authenticated={}",
                                response.getRequestId(), response.getUsername(), response.isAuthenticated());
                    }
                });
    }
}
