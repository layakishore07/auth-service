package com.example.authservice.document;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Document(collection = "otps")
public class Otp {

    private String id;

    @Indexed(unique = true)
    private String email;

    private String otp;

    private Instant expiryTime;

    @Builder.Default
    private Integer attempts =0;
}
