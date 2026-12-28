package com.aisoc.website;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class WebsiteApplicationTests {
    private static final String RUN = "/api/runs/846f77f9-5059-4cd7-b279-681bbd053634";
    private static final AtomicReference<String> upload = new AtomicReference<>();
    private static HttpServer upstream;
    private final HttpClient client = HttpClient.newHttpClient();

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry properties) throws IOException {
        upstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        upstream.createContext("/api/", exchange -> {
            String path = exchange.getRequestURI().toString();
            boolean post = exchange.getRequestMethod().equals("POST");
            if (post) {
                upload.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            }
            int status = path.endsWith("incidents") ? 404 : post ? 202 : 200;
            if (exchange.getRequestHeaders().containsKey("Authorization")) {
                status = 403;
            }
            byte[] body = ("{\"path\":\"" + path + "\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            try (var stream = exchange.getResponseBody()) {
                stream.write(body);
            }
        });
        upstream.start();
        properties.add("analysis.url", () -> "http://127.0.0.1:" + upstream.getAddress().getPort());
    }

    @AfterAll
    static void shutdown() {
        upstream.stop(0);
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer test-only");
    }

    private HttpResponse<String> send(HttpRequest.Builder builder) throws Exception {
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void forwardsOnlySupportedPathsAndFilters() throws Exception {
        for (var path : new String[] {"/api/health", "/api/lanes", "/api/models", RUN,
                RUN + "/results?lane=siem_edr&min_conf=0.5&limit=20"}) {
            var response = send(request(path));
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body()).contains(path);
        }
        assertThat(send(request(RUN + "/incidents")).statusCode()).isEqualTo(404);
        assertThat(send(request("/api/unknown")).statusCode()).isEqualTo(404);
        assertThat(send(request(RUN + "/results?limit=10001")).statusCode()).isEqualTo(422);
    }

    @Test
    void preservesUploadOrderAndRejectsMissingLane() throws Exception {
        String files = "--test\r\nContent-Disposition: form-data; name=\"files[]\"; filename=\"one.csv\"\r\n\r\nfirst-row\r\n"
                + "--test\r\nContent-Disposition: form-data; name=\"files[]\"; filename=\"two.csv\"\r\n\r\nsecond-row\r\n"
                + "--test\r\nContent-Disposition: form-data; name=\"lanes[]\"\r\n\r\nnetflow\r\n";
        String secondLane = "--test\r\nContent-Disposition: form-data; name=\"lanes[]\"\r\n\r\nsiem_edr\r\n";
        var post = request("/api/runs").header("Content-Type", "multipart/form-data; boundary=test");
        assertThat(send(post.POST(HttpRequest.BodyPublishers.ofString(files + "--test--\r\n")))
                .statusCode()).isEqualTo(422);
        var response = send(post.POST(HttpRequest.BodyPublishers.ofString(files + secondLane + "--test--\r\n")));
        assertThat(response.statusCode()).isEqualTo(202);
        assertThat(upload.get()).containsSubsequence("files[]", "one.csv", "first-row",
                "files[]", "two.csv", "second-row", "lanes[]", "netflow", "lanes[]", "siem_edr");
    }
}
