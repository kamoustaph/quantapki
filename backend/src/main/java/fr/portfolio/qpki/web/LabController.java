package fr.portfolio.qpki.web;

import fr.portfolio.qpki.lab.LabService;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/lab")
public class LabController {

    private final LabService lab;

    public LabController(LabService lab) {
        this.lab = lab;
    }

    @GetMapping("/benchmark")
    public Map<String, List<?>> benchmark(@RequestParam(defaultValue = "20") int iterations) {
        int n = Math.max(1, Math.min(iterations, 100));
        return Map.of("signatures", lab.signatureBenchmark(n), "kems", lab.kemBenchmark(n));
    }

    public record HybridRequest(@NotBlank @Size(max = 2000) String message) { }

    @PostMapping("/hybrid")
    public LabService.HybridDemo hybrid(@RequestBody @jakarta.validation.Valid HybridRequest req) {
        return lab.hybridEncryption(req.message());
    }
}
