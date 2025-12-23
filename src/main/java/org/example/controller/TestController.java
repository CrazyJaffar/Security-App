package org.example.controller;

import org.example.dto.SecureResponse;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * TestController provides a simple secured endpoint to verify JWT-based authentication.
 */
@RestController
@RequestMapping("/test")
public class TestController {

    @GetMapping("/secure")
    public SecureResponse secure(Authentication authentication) {
        // Authentication.getName() typically returns the username (subject)
        return new SecureResponse(authentication.getName());
    }
}
