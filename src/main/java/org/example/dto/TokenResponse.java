package org.example.dto;

/**
 * Simple response holder for returning a JWT token.
 * Implemented as a record for brevity and immutability.
 */
public record TokenResponse(String token) {
}

