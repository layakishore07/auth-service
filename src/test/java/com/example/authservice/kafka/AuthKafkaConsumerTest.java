package com.example.authservice.kafka;

import com.example.authservice.dto.AuthRequest;
import com.example.authservice.dto.AuthResponse;
import com.example.authservice.service.AuthService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthKafkaConsumerTest {

    @Mock
    private AuthService authService;

    @Mock
    private AuthKafkaProducer authKafkaProducer;

    @InjectMocks
    private AuthKafkaConsumer authKafkaConsumer;

    @Test
    void consumeAuthRequestPublishesAuthenticationResult() {
        AuthRequest request = new AuthRequest(
                "req-101", "testuser@example.com", "testuser@example.com", "password123");
        AuthResponse expected = AuthResponse.builder()
                .requestId("req-101")
                .username("testuser@example.com")
                .email("testuser@example.com")
                .authenticated(true)
                .message("Authentication successful")
                .build();
        when(authService.authenticate(
                "req-101", "testuser@example.com", "testuser@example.com", "password123"))
                .thenReturn(expected);

        authKafkaConsumer.consumeAuthRequest(request);

        verify(authKafkaProducer).sendAuthResponse(expected);
    }

    @Test
    void consumeAuthRequestIgnoresNullPayload() {
        authKafkaConsumer.consumeAuthRequest(null);

        verifyNoInteractions(authService, authKafkaProducer);
    }

    @Test
    void consumeAuthRequestHandlesMissingRequestId() {
        AuthRequest request = new AuthRequest(
                "", "testuser@example.com", "testuser@example.com", "password123");

        authKafkaConsumer.consumeAuthRequest(request);

        ArgumentCaptor<AuthResponse> captor = ArgumentCaptor.forClass(AuthResponse.class);
        verify(authKafkaProducer).sendAuthResponse(captor.capture());

        AuthResponse response = captor.getValue();
        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("requestId is required");
    }

    @Test
    void consumeAuthRequestHandlesProcessingExceptionGracefully() {
        AuthRequest request = new AuthRequest(
                "req-102", "testuser@example.com", "testuser@example.com", "password123");
        when(authService.authenticate(
                "req-102", "testuser@example.com", "testuser@example.com", "password123"))
                .thenThrow(new RuntimeException("MongoDB unavailable"));

        authKafkaConsumer.consumeAuthRequest(request);

        ArgumentCaptor<AuthResponse> captor = ArgumentCaptor.forClass(AuthResponse.class);
        verify(authKafkaProducer).sendAuthResponse(captor.capture());

        AuthResponse response = captor.getValue();
        assertThat(response.getRequestId()).isEqualTo("req-102");
        assertThat(response.getUsername()).isEqualTo("testuser@example.com");
        assertThat(response.isAuthenticated()).isFalse();
        assertThat(response.getMessage()).isEqualTo("Authentication processing error");
    }
}
