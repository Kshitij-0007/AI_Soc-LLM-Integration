package com.aisoc.website;

import java.util.List;
import java.util.UUID;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api")
class AnalysisController {
    private final AnalysisService analysis;

    AnalysisController(AnalysisService analysis) {
        this.analysis = analysis;
    }

    @GetMapping("/health")
    ResponseEntity<byte[]> health() {
        return analysis.health();
    }

    @GetMapping("/lanes")
    ResponseEntity<byte[]> lanes() {
        return analysis.lanes();
    }

    @GetMapping("/models")
    ResponseEntity<byte[]> models() {
        return analysis.models();
    }

    @PostMapping(path = "/runs", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    ResponseEntity<byte[]> createRun(@RequestParam("files[]") List<MultipartFile> files,
                                     @RequestParam("lanes[]") List<String> lanes) {
        return analysis.submit(files, lanes);
    }

    @GetMapping("/runs/{runId}")
    ResponseEntity<byte[]> run(@PathVariable UUID runId) {
        return analysis.status(runId);
    }

    @GetMapping("/runs/{runId}/results")
    ResponseEntity<byte[]> results(@PathVariable UUID runId,
                                   @RequestParam(required = false) String lane,
                                   @RequestParam(name = "min_conf", defaultValue = "0") double minConfidence,
                                   @RequestParam(defaultValue = "100") int limit) {
        return analysis.results(runId, lane, minConfidence, limit);
    }

    @GetMapping("/runs/{runId}/incidents")
    ResponseEntity<byte[]> incidents(@PathVariable UUID runId) {
        return analysis.incidents(runId);
    }
}
