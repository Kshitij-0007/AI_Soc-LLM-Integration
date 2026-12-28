package com.aisoc.website;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@Service
class AnalysisService {
    private final RestClient client;

    AnalysisService(RestClient analysisClient) {
        client = analysisClient;
    }

    ResponseEntity<byte[]> health() {
        return forward(client.get().uri("/api/health"));
    }

    ResponseEntity<byte[]> lanes() {
        return forward(client.get().uri("/api/lanes"));
    }

    ResponseEntity<byte[]> models() {
        return forward(client.get().uri("/api/models"));
    }

    ResponseEntity<byte[]> submit(List<MultipartFile> files, List<String> lanes) {
        if (files.isEmpty() || files.size() != lanes.size() || lanes.stream().anyMatch(String::isBlank)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "Provide one lane for each file");
        }
        var parts = new LinkedMultiValueMap<String, Object>();
        for (var file : files) {
            String name = file.getOriginalFilename();
            if (name == null || name.isBlank() || name.chars().anyMatch(Character::isISOControl)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid filename");
            }
            parts.add("files[]", file.getResource());
        }
        parts.addAll("lanes[]", lanes);
        return forward(client.post().uri("/api/runs")
                .contentType(MediaType.MULTIPART_FORM_DATA).body(parts));
    }

    ResponseEntity<byte[]> status(UUID runId) {
        return forward(client.get().uri("/api/runs/{id}", runId));
    }

    ResponseEntity<byte[]> results(UUID runId, String lane, double minConfidence, int limit) {
        if (!Double.isFinite(minConfidence) || minConfidence < 0 || minConfidence > 1
                || limit < 1 || limit > 10000) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "Invalid results filter");
        }
        return forward(client.get().uri(uri -> uri.path("/api/runs/{id}/results")
                .queryParamIfPresent("lane", Optional.ofNullable(lane))
                .queryParam("min_conf", minConfidence)
                .queryParam("limit", limit).build(runId)));
    }

    ResponseEntity<byte[]> incidents(UUID runId) {
        return forward(client.get().uri("/api/runs/{id}/incidents", runId));
    }

    // Keep FastAPI's JSON contract and status. Never relay browser credentials or upstream cookies.
    private ResponseEntity<byte[]> forward(RestClient.RequestHeadersSpec<?> request) {
        return request.accept(MediaType.APPLICATION_JSON).exchange((ignored, response) -> {
            var type = response.getHeaders().getContentType();
            if (type == null || !type.isCompatibleWith(MediaType.APPLICATION_JSON)
                    || response.getStatusCode().is3xxRedirection()) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Invalid analysis service response");
            }
            return ResponseEntity.status(response.getStatusCode())
                    .contentType(MediaType.APPLICATION_JSON)
                    .header("Cache-Control", "no-store")
                    .body(response.getBody().readAllBytes());
        });
    }
}
