package org.example.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.example.service.CustomUserDetailsService;
import org.example.service.JwtService;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * JwtAuthenticationFilter extracts JWT tokens from the Authorization header and validates them.
 *
 * Purpose:
 * - Intercept every HTTP request once.
 * - Look for an Authorization header with value "Bearer <token>".
 * - If present, validate the token using JwtService.
 * - If token is valid, load UserDetails and set an authenticated UsernamePasswordAuthenticationToken
 *   into the SecurityContext so downstream code knows the request is authenticated.
 *
 * Detailed logic steps:
 * 1. Read the Authorization header from the request.
 * 2. If the header is missing or doesn't start with "Bearer ", continue the filter chain (no auth set).
 * 3. Extract the token substring after "Bearer ".
 * 4. Use JwtService to extract username from the token.
 * 5. If username is not null and SecurityContext has no Authentication, load UserDetails.
 * 6. Validate the token against the loaded UserDetails (checks signature and expiry).
 * 7. If valid, create an authenticated UsernamePasswordAuthenticationToken with the user's authorities
 *    and set it into the SecurityContext.
 * 8. Continue the filter chain.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;

    public JwtAuthenticationFilter(JwtService jwtService, CustomUserDetailsService userDetailsService) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain) throws ServletException, IOException {
        // 1. Get Authorization header
        final String authHeader = request.getHeader("Authorization");

        // 2. Check if header is present and starts with "Bearer "
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            // If not, proceed without setting authentication
            filterChain.doFilter(request, response);
            return;
        }

        // 3. Extract token
        final String token = authHeader.substring(7);

        // 4. Extract username from token (may throw if token invalid)
        String username;
        try {
            username = jwtService.extractUsername(token);
        } catch (Exception ex) {
            // If token parsing fails, do not set authentication and continue
            filterChain.doFilter(request, response);
            return;
        }

        // 5. If username present and no current authentication, validate
        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);

            // 6. Validate token matches user details and is not expired
            if (jwtService.isTokenValid(token, userDetails)) {
                // 7. Create auth token and set in context
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails, null, userDetails.getAuthorities());
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }

        // 8. Continue filter chain
        filterChain.doFilter(request, response);
    }
}

