package com.example.ss17_02.jwt;



import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import java.util.Date;
import javax.crypto.SecretKey;

@Component
public class JwtTokenProvider {

    private final SecretKey JWT_SECRET = Jwts.SIG.HS256.key().build();

    private final long JWT_EXPIRATION = 86400000L;


    public String getUsernameFromJWT(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(JWT_SECRET)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        return claims.getSubject();
    }


    public boolean validateToken(String authToken, UserDetails userDetails) {
        try {

            Claims claims = Jwts.parser()
                    .verifyWith(JWT_SECRET)
                    .build()
                    .parseSignedClaims(authToken)
                    .getPayload();

            String usernameInToken = claims.getSubject();
            boolean isUsernameValid = usernameInToken.equals(userDetails.getUsername());

            boolean isTokenExpired = claims.getExpiration().before(new Date());

            return (isUsernameValid && !isTokenExpired);
        } catch (Exception ex) {

            return false;
        }
    }
}