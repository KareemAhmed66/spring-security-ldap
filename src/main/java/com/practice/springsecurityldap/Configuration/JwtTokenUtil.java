package com.practice.springsecurityldap.Configuration;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.stream.Collectors;

@Component
public class JwtTokenUtil {

    private static final Logger logger = LoggerFactory.getLogger(JwtTokenUtil.class);

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration}")
    private long jwtExpirationMs;

    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(jwtSecret.getBytes());
    }

    public String generateToken(Authentication authentication) {
        logger.debug("Generating JWT token for user: {}", authentication.getName());

        String username = authentication.getName();
        String authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));

        logger.debug("Token authorities for user {}: {}", username, authorities);

        Date issuedAt = new Date();
        Date expirationDate = new Date(System.currentTimeMillis() + jwtExpirationMs);

        logger.debug("Token timing - Issued at: {}, Expires at: {}, Duration: {}ms",
            issuedAt, expirationDate, jwtExpirationMs);

        String token = Jwts.builder()
                .setSubject(username)
                .claim("authorities", authorities)
                .setIssuedAt(issuedAt)
                .setExpiration(expirationDate)
                .signWith(getSigningKey())
                .compact();

        logger.info("JWT token generated successfully for user: {}, token length: {}", username, token.length());
        logger.debug("Generated token (first 20 chars): {}...", token.substring(0, Math.min(20, token.length())));

        return token;
    }

    public String getUsernameFromToken(String token) {
        logger.debug("Extracting username from JWT token");

        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token)
                    .getBody();

            String username = claims.getSubject();
            logger.debug("Username extracted from token: {}", username);
            return username;
        } catch (Exception e) {
            logger.error("Error extracting username from token: {}", e.getMessage());
            throw e;
        }
    }

    public boolean validateToken(String token) {
        logger.debug("Validating JWT token");

        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token)
                    .getBody();

            Date expiration = claims.getExpiration();
            Date now = new Date();
            boolean isValid = expiration.after(now);

            logger.debug("Token validation - Expires: {}, Current time: {}, Valid: {}",
                expiration, now, isValid);

            if (isValid) {
                logger.debug("JWT token is valid for user: {}", claims.getSubject());
            } else {
                logger.warn("JWT token has expired for user: {}", claims.getSubject());
            }

            return isValid;
        } catch (ExpiredJwtException e) {
            logger.warn("JWT token has expired: {}", e.getMessage());
            return false;
        } catch (UnsupportedJwtException e) {
            logger.error("JWT token is unsupported: {}", e.getMessage());
            return false;
        } catch (MalformedJwtException e) {
            logger.error("JWT token is malformed: {}", e.getMessage());
            return false;
        } catch (SecurityException e) {
            logger.error("JWT signature validation failed: {}", e.getMessage());
            return false;
        } catch (IllegalArgumentException e) {
            logger.error("JWT token is invalid: {}", e.getMessage());
            return false;
        } catch (Exception e) {
            logger.error("Unexpected error during JWT validation: {}", e.getMessage(), e);
            return false;
        }
    }

    public Claims getClaimsFromToken(String token) {
        logger.debug("Extracting claims from JWT token");

        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token)
                    .getBody();

            logger.debug("Claims extracted - Subject: {}, Authorities: {}, Issued: {}, Expires: {}",
                claims.getSubject(),
                claims.get("authorities"),
                claims.getIssuedAt(),
                claims.getExpiration());

            return claims;
        } catch (Exception e) {
            logger.error("Error extracting claims from token: {}", e.getMessage());
            throw e;
        }
    }
}
