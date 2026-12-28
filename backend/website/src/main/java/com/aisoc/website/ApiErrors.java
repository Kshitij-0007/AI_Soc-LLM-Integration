package com.aisoc.website;

import java.net.http.HttpTimeoutException;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.server.ResponseStatusException;

@RestControllerAdvice
class ApiErrors {
    @ExceptionHandler(ResourceAccessException.class)
    ResponseEntity<Map<String, String>> unavailable(ResourceAccessException error) {
        if (error.contains(HttpTimeoutException.class)) {
            return ResponseEntity.status(HttpStatus.GATEWAY_TIMEOUT)
                    .body(Map.of("detail", "The analysis service timed out"));
        }
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                .body(Map.of("detail", "The analysis service is unavailable"));
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> invalidRequest(ResponseStatusException error) {
        return ResponseEntity.status(error.getStatusCode())
                .body(Map.of("detail", error.getReason() == null ? "Request failed" : error.getReason()));
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    ResponseEntity<Map<String, String>> oversized() {
        return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE)
                .body(Map.of("detail", "The upload exceeds the configured size limit"));
    }
}
