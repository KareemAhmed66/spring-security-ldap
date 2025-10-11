package com.practice.springsecurityldap.Configuration;

import io.jsonwebtoken.Claims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    @Autowired
    private JwtTokenUtil jwtTokenUtil;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                  FilterChain filterChain) throws ServletException, IOException {

        String requestURI = request.getRequestURI();
        String method = request.getMethod();

        logger.debug("Processing request: {} {}", method, requestURI);

        String authHeader = request.getHeader("Authorization");
        String token = null;
        String username = null;

        if (authHeader != null) {
            logger.debug("Authorization header found: {}", authHeader.startsWith("Bearer ") ? "Bearer [TOKEN]" : authHeader);

            if (authHeader.startsWith("Bearer ")) {
                token = authHeader.substring(7);
                logger.debug("JWT token extracted from Authorization header, length: {}", token.length());

                try {
                    username = jwtTokenUtil.getUsernameFromToken(token);
                    logger.debug("Username extracted from JWT token: {}", username);
                } catch (Exception e) {
                    logger.error("Cannot get username from token for request {} {}: {}", method, requestURI, e.getMessage());
                }
            } else {
                logger.debug("Authorization header does not start with 'Bearer ' for request {} {}", method, requestURI);
            }
        } else {
            logger.debug("No Authorization header found for request {} {}", method, requestURI);
        }

        if (username != null) {
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                logger.debug("No existing authentication in SecurityContext, validating JWT token for user: {}", username);

                if (jwtTokenUtil.validateToken(token)) {
                    logger.debug("JWT token validation successful for user: {}", username);

                    try {
                        Claims claims = jwtTokenUtil.getClaimsFromToken(token);
                        String authoritiesString = claims.get("authorities", String.class);

                        logger.debug("Authorities from token for user {}: {}", username, authoritiesString);

                        List<SimpleGrantedAuthority> authorities = Arrays.stream(authoritiesString.split(","))
                                .map(SimpleGrantedAuthority::new)
                                .collect(Collectors.toList());

                        logger.debug("Parsed authorities for user {}: {}", username, authorities);

                        UsernamePasswordAuthenticationToken authToken =
                            new UsernamePasswordAuthenticationToken(username, null, authorities);
                        authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                        SecurityContextHolder.getContext().setAuthentication(authToken);

                        logger.info("JWT authentication successful for user: {} accessing {} {}", username, method, requestURI);
                        logger.debug("SecurityContext updated with authentication for user: {}", username);

                    } catch (Exception e) {
                        logger.error("Error setting up authentication for user {}: {}", username, e.getMessage(), e);
                    }
                } else {
                    logger.warn("JWT token validation failed for user: {} accessing {} {}", username, method, requestURI);
                }
            } else {
                logger.debug("Authentication already exists in SecurityContext for request {} {}", method, requestURI);
            }
        } else {
            logger.debug("No username extracted from token, proceeding without authentication for {} {}", method, requestURI);
        }

        logger.debug("Continuing filter chain for {} {}", method, requestURI);
        filterChain.doFilter(request, response);
    }
}
