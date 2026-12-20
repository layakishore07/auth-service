package com.example.authservice.service;

import lombok.RequiredArgsConstructor;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class EmailService {

    private  final JavaMailSender mailSender;

    public void sendOtpEmail(String email, String otp) {
        SimpleMailMessage message = new SimpleMailMessage();

        message.setFrom("layakishore1234@gmail.com");
        message.setTo(email);
        message.setSubject("Email Verification OTP");

        message.setText(
                "Hello,\n\n" +
                        "Your email verification OTP is: " + otp +
                        "\n\nThis OTP is valid for 7 minutes." +
                        "\n\nPlease do not share this OTP with anyone.");
        mailSender.send(message);
    }
}
