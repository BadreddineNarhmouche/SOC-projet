package com.soc.iocanalyzer.controller;

import com.soc.iocanalyzer.dto.IocAnalysisResponse;
import com.soc.iocanalyzer.dto.IocLookupRequest;
import com.soc.iocanalyzer.model.enums.IocType;
import com.soc.iocanalyzer.service.IocAnalysisService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/ioc")
@Tag(name = "IOC Analysis", description = "API pour l'analyse d'Indicateurs de Compromission")
public class IocAnalysisController {

    private static final Logger logger = LoggerFactory.getLogger(IocAnalysisController.class);

    private final IocAnalysisService iocAnalysisService;

    @Autowired
    public IocAnalysisController(IocAnalysisService iocAnalysisService) {
        this.iocAnalysisService = iocAnalysisService;
    }

    @PostMapping("/lookup")
    @Operation(
        summary = "Analyser un IOC",
        description = "Analyse un Indicateur de Compromission (hash, URL, IP, domaine) et retourne les résultats enrichis"
    )
    @ApiResponses(value = {
        @ApiResponse(responseCode = "200", description = "Analyse réussie",
            content = @Content(schema = @Schema(implementation = IocAnalysisResponse.class))),
        @ApiResponse(responseCode = "400", description = "Requête invalide"),
        @ApiResponse(responseCode = "401", description = "Non autorisé"),
        @ApiResponse(responseCode = "500", description = "Erreur interne du serveur")
    })
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<IocAnalysisResponse> analyzeIoc(
            @Valid @RequestBody IocLookupRequest request) {
        
        logger.info("Received IOC analysis request: {} of type: {}", 
                   request.getIocValue(), request.getIocType());
        
        try {
            IocAnalysisResponse response = iocAnalysisService.analyzeIoc(
                request.getIocValue(), request.getIocType());
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            logger.error("Error analyzing IOC: {}", request.getIocValue(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @GetMapping("/{id}")
    @Operation(
        summary = "Récupérer une analyse par ID",
        description = "Récupère les détails d'une analyse d'IOC par son identifiant"
    )
    @ApiResponses(value = {
        @ApiResponse(responseCode = "200", description = "Analyse trouvée",
            content = @Content(schema = @Schema(implementation = IocAnalysisResponse.class))),
        @ApiResponse(responseCode = "404", description = "Analyse non trouvée"),
        @ApiResponse(responseCode = "401", description = "Non autorisé")
    })
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<IocAnalysisResponse> getAnalysisById(
            @Parameter(description = "ID de l'analyse") @PathVariable Long id) {
        
        Optional<IocAnalysisResponse> analysis = iocAnalysisService.getAnalysisById(id);
        return analysis.map(ResponseEntity::ok)
                     .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/value/{iocValue}")
    @Operation(
        summary = "Récupérer une analyse par valeur IOC",
        description = "Récupère les détails d'une analyse d'IOC par sa valeur"
    )
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<IocAnalysisResponse> getAnalysisByIocValue(
            @Parameter(description = "Valeur de l'IOC") @PathVariable String iocValue) {
        
        Optional<IocAnalysisResponse> analysis = iocAnalysisService.getAnalysisByIocValue(iocValue);
        return analysis.map(ResponseEntity::ok)
                     .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping
    @Operation(
        summary = "Récupérer toutes les analyses",
        description = "Récupère la liste de toutes les analyses d'IOC"
    )
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<List<IocAnalysisResponse>> getAllAnalyses() {
        List<IocAnalysisResponse> analyses = iocAnalysisService.getAllAnalyses();
        return ResponseEntity.ok(analyses);
    }

    @GetMapping("/type/{iocType}")
    @Operation(
        summary = "Récupérer les analyses par type",
        description = "Récupère toutes les analyses d'un type d'IOC spécifique"
    )
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<List<IocAnalysisResponse>> getAnalysesByType(
            @Parameter(description = "Type d'IOC") @PathVariable String iocType) {
        
        try {
            IocType type = IocType.valueOf(iocType.toUpperCase());
            List<IocAnalysisResponse> analyses = iocAnalysisService.getAnalysesByType(type);
            return ResponseEntity.ok(analyses);
        } catch (IllegalArgumentException e) {
            logger.warn("Invalid IOC type: {}", iocType);
            return ResponseEntity.badRequest().build();
        }
    }

    @GetMapping("/threat-level/{threatLevel}")
    @Operation(
        summary = "Récupérer les analyses par niveau de menace",
        description = "Récupère toutes les analyses d'un niveau de menace spécifique"
    )
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<List<IocAnalysisResponse>> getAnalysesByThreatLevel(
            @Parameter(description = "Niveau de menace") @PathVariable String threatLevel) {
        
        List<IocAnalysisResponse> analyses = iocAnalysisService.getAnalysesByThreatLevel(threatLevel);
        return ResponseEntity.ok(analyses);
    }

    @GetMapping("/recent")
    @Operation(
        summary = "Récupérer les analyses récentes",
        description = "Récupère les analyses des dernières 24 heures"
    )
    @PreAuthorize("hasRole('USER') or hasRole('ADMIN')")
    public ResponseEntity<List<IocAnalysisResponse>> getRecentAnalyses() {
        List<IocAnalysisResponse> analyses = iocAnalysisService.getRecentAnalyses();
        return ResponseEntity.ok(analyses);
    }

    @DeleteMapping("/{id}")
    @Operation(
        summary = "Supprimer une analyse",
        description = "Supprime une analyse d'IOC par son identifiant"
    )
    @ApiResponses(value = {
        @ApiResponse(responseCode = "200", description = "Analyse supprimée"),
        @ApiResponse(responseCode = "404", description = "Analyse non trouvée"),
        @ApiResponse(responseCode = "403", description = "Accès interdit")
    })
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> deleteAnalysis(
            @Parameter(description = "ID de l'analyse") @PathVariable Long id) {
        
        boolean deleted = iocAnalysisService.deleteAnalysis(id);
        return deleted ? ResponseEntity.ok().build() : ResponseEntity.notFound().build();
    }

    @GetMapping("/health")
    @Operation(
        summary = "Vérifier la santé de l'API",
        description = "Endpoint de santé pour vérifier que l'API fonctionne"
    )
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("IOC Analyzer API is running");
    }
} 