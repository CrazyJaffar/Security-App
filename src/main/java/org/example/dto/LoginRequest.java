package org.example.dto;

/**
 * DTO for login requests implemented as a Java record.
 *
 * Purpose:
 * - Represents the payload sent by clients when logging in: username and password.
 * - Using a record keeps the type immutable and concise. Spring + Jackson can bind JSON to records.
 */
public record LoginRequest(String username, String password) {
}
