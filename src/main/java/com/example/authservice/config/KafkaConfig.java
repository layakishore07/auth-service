package com.example.authservice.config;

import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.clients.admin.NewTopic;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.config.TopicBuilder;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.util.backoff.FixedBackOff;

@Slf4j
@Configuration
public class KafkaConfig {

    @Value("${app.kafka.topics.auth-request}")
    private String authRequestTopic;

    @Value("${app.kafka.topics.auth-response}")
    private String authResponseTopic;

    @Bean
    public NewTopic authRequestTopic() {
        return TopicBuilder.name(authRequestTopic)
                .partitions(1)
                .replicas(1)
                .build();
    }

    @Bean
    public NewTopic authResponseTopic() {
        return TopicBuilder.name(authResponseTopic)
                .partitions(1)
                .replicas(1)
                .build();
    }

    @Bean
    public DefaultErrorHandler kafkaErrorHandler() {
        return new DefaultErrorHandler(
                (record, exception) -> log.error(
                        "Skipping invalid Kafka record on topic={} partition={} offset={}: {}",
                        record.topic(), record.partition(), record.offset(), exception.getMessage()
                ),
                new FixedBackOff(0L, 0L)
        );
    }
}
