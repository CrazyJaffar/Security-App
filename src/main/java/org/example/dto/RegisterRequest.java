package org.example.dto;

/**
 * DTO for registration requests implemented as a Java record.
 *
 * Purpose:
 * - Represents the payload sent by clients when registering: username and password.
 * - Records are concise and immutable.
 */
public record RegisterRequest(String username, String password) {
}
