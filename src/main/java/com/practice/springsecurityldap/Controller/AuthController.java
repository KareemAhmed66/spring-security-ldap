package com.practice.springsecurityldap.Controller;

import com.practice.springsecurityldap.Configuration.JwtTokenUtil;
import com.practice.springsecurityldap.dto.ErrorResponse;
import com.practice.springsecurityldap.dto.JwtResponse;
import com.practice.springsecurityldap.dto.LoginRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*", maxAge = 3600)
public class AuthController {

    private static final Logger logger = LoggerFactory.getLogger(AuthController.class);

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtTokenUtil jwtTokenUtil;

    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest) {
        logger.info("Authentication attempt for user: {}", loginRequest.getUsername());
        logger.debug("Login request received: username={}", loginRequest.getUsername());

        try {
            logger.debug("Creating authentication token for user: {}", loginRequest.getUsername());
            Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                    loginRequest.getUsername(),
                    loginRequest.getPassword()
                )
            );

            logger.info("LDAP authentication successful for user: {}", loginRequest.getUsername());
            logger.debug("Authentication object: isAuthenticated={}, principal={}, authorities={}",
                authentication.isAuthenticated(),
                authentication.getName(),
                authentication.getAuthorities());

            String jwt = jwtTokenUtil.generateToken(authentication);
            logger.debug("JWT token generated for user: {}, token length: {}",
                loginRequest.getUsername(), jwt.length());

            List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

            logger.info("User {} authenticated successfully with roles: {}",
                loginRequest.getUsername(), roles);

            return ResponseEntity.ok(new JwtResponse(jwt, authentication.getName(), roles));

        } catch (BadCredentialsException e) {
            logger.warn("Authentication failed for user: {} - Invalid credentials", loginRequest.getUsername());
            logger.debug("BadCredentialsException details: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ErrorResponse("Authentication Failed", "Invalid username or password", 401));
        } catch (Exception e) {
            logger.error("Unexpected error during authentication for user: {} - {}",
                loginRequest.getUsername(), e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new ErrorResponse("Authentication Error", "An error occurred during authentication", 500));
        }
    }

    @GetMapping("/validate")
    public ResponseEntity<?> validateToken(@RequestHeader("Authorization") String authHeader) {
        logger.debug("Token validation request received");

        try {
            if (authHeader != null && authHeader.startsWith("Bearer ")) {
                String token = authHeader.substring(7);
                logger.debug("Extracting JWT token from Authorization header, token length: {}", token.length());

                if (jwtTokenUtil.validateToken(token)) {
                    String username = jwtTokenUtil.getUsernameFromToken(token);
                    logger.info("Token validation successful for user: {}", username);
                    logger.debug("Valid token for user: {}", username);
                    return ResponseEntity.ok().body("{\"valid\": true, \"username\": \"" + username + "\"}");
                } else {
                    logger.warn("Token validation failed - token is invalid or expired");
                }
            } else {
                logger.warn("Token validation failed - missing or malformed Authorization header");
            }

            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ErrorResponse("Invalid Token", "Token is invalid or expired", 401));
        } catch (Exception e) {
            logger.error("Error during token validation: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ErrorResponse("Token Validation Error", "Error validating token", 401));
        }
    }
}
