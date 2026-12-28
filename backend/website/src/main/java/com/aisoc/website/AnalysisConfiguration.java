package com.aisoc.website;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

@Configuration(proxyBeanMethods = false)
class AnalysisConfiguration {
    @Bean
    RestClient analysisClient(@Value("${analysis.url}") URI url,
                              @Value("${analysis.connect-timeout}") Duration connectTimeout,
                              @Value("${analysis.request-timeout}") Duration requestTimeout) {
        var http = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        var requests = new JdkClientHttpRequestFactory(http);
        requests.setReadTimeout(requestTimeout);
        return RestClient.builder().baseUrl(url.toString()).requestFactory(requests).build();
    }
}
