package com.example.authservice.repository;

import com.example.authservice.document.Otp;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface OtpRepository extends MongoRepository<Otp, String> {

    Optional<Otp> findByEmail(String email);

    void deleteByEmail(String email);
}
