package org.example.dto;

/**
 * Response returned after successful registration.
 * Implemented as a record for brevity.
 */
public record UserResponse(Long id, String username) {
}

