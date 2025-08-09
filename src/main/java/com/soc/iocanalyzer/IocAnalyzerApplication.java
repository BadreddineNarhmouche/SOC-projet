package com.soc.iocanalyzer;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cache.annotation.EnableCaching;

@SpringBootApplication
@EnableCaching
public class IocAnalyzerApplication {

    public static void main(String[] args) {
        SpringApplication.run(IocAnalyzerApplication.class, args);
    }
} 