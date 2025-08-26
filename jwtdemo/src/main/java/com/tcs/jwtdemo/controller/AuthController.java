package com.tcs.jwtdemo.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.tcs.jwtdemo.DTO.AuthResponse;
import com.tcs.jwtdemo.DTO.LoginRequest;
import com.tcs.jwtdemo.DTO.RegisterRequest;
import com.tcs.jwtdemo.entity.User;
import com.tcs.jwtdemo.repository.UserRepository;
import com.tcs.jwtdemo.service.CustomUserDetailsService;
import com.tcs.jwtdemo.util.JwtUtil;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
	
	@Autowired
	private AuthenticationManager authenticationManager;
	
	@Autowired
	private CustomUserDetailsService userDetailsService;
	
	@Autowired
	private JwtUtil jwtUtil;
	
	@Autowired
	private UserRepository userRepository;
	
	
	@PostMapping("/register")
	public ResponseEntity<?> register(@RequestBody RegisterRequest request){
		if(userRepository.findByUsername(request.getUsername()).isPresent()) {
			return ResponseEntity.badRequest().body("Username already exists");
		}
		
		User user = new User();
		user.setUsername(request.getUsername());
		user.setPassword(new BCryptPasswordEncoder().encode(request.getPassword()));
		userRepository.save(user);
		
		return ResponseEntity.ok("User registered successfully");
	}
	
	@PostMapping("/login")
	public ResponseEntity<AuthResponse> login(@RequestBody LoginRequest request){
		authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));
		
		UserDetails userDetails =  userDetailsService.loadUserByUsername(request.getUsername());
		String token = jwtUtil.generateToken(userDetails.getUsername());
		
		return ResponseEntity.ok(new AuthResponse(token));
	}

}
