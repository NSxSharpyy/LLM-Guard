# Day 26: Full-Stack Cold-Boot Smoke Test Report

## 1. Objective

The objective of Day 26 was to validate the complete LLM Guard DLP stack after a cold boot using Docker Compose.

The test verifies that:

- All required services start successfully.
- The DLP engine initializes in less than 2.5 seconds.
- The proxy successfully processes a real request.
- Sensitive information is masked before reaching the mock LLM.
- The original information is restored in the response.
- Session cleanup works correctly.
- The Redis persistent volume remains available after the Compose restart.

## 2. Application Architecture

The Day 26 environment consists of three Docker Compose services:

| Service | Responsibility |
|---|---|
| `redis-day18` | Stores temporary masked-value mappings |
| `mock-llm` | Simulates the external LLM service |
| `mock-proxy` | Applies DLP masking, forwards requests and restores responses |

### Request workflow

1. A client sends a prompt containing sensitive information to the mock proxy.
2. The DLP engine detects sensitive entities.
3. The interceptor masks the detected information.
4. The masked prompt is forwarded to the mock LLM.
5. The mock LLM generates a response.
6. The proxy restores the original information using the vault.
7. The client receives the restored response.

The original email address must never be exposed to the mock LLM.

## 3. DLP Initialization Measurement

A performance measurement was added around the `DLPInterceptor` initialization in `mock_integration/mock_proxy_server.py`.

The implementation uses Python's `time.perf_counter()` to measure the actual initialization duration.

The measured value is exposed through the proxy `/health` endpoint as:

`dlp_initialization_seconds`

The target initialization time is less than 2.5 seconds.

## 4. spaCy Model Optimization

The original Docker configuration used the larger `en_core_web_lg` model.

To reduce initialization time and Docker image size, the Docker configuration was optimized to use `en_core_web_sm`.

The model is configurable through the `DLP_SPACY_MODEL` environment variable.

Model selection:

- Python configuration defaults to `en_core_web_lg` when the environment variable is not set.
- The Docker image installs `en_core_web_sm` and sets it as its default.
- Docker Compose explicitly selects `en_core_web_sm` for the mock proxy.

The optimization was validated using representative entity-recognition cases and focused tests.

**Focused validation result: 104 tests passed.**

The representative cases produced the expected entity types with both models. This is representative validation, not proof of complete equivalence between the models.

## 5. Baseline vs Optimized Performance

The following measurements compare the original baseline with the optimized Docker environment.

| Metric | Baseline | Optimized |
|---|---:|---:|
| Cold boot time | 14.2239 seconds | 7.1062 seconds |
| DLP initialization time | 2.7943 seconds | 0.4201 seconds |
| First successful request | 15.2614 seconds | 0.4234 seconds |

### Performance improvement

- DLP initialization improved by approximately **85.0%**.
- Cold boot time improved by approximately **50.0%**.
- The optimized DLP initialization time is below the required 2.5-second target.

## 6. Docker Image Optimization

The Docker image was rebuilt after changing the spaCy model configuration.

| Item | Result |
|---|---|
| Previous image size | Approximately 1.96 GB |
| Optimized image size | Approximately 755 MB |
| Previous spaCy model | `en_core_web_lg` |
| Optimized spaCy model | `en_core_web_sm` |

The optimized image reduces the image size and supports faster DLP initialization.

## 7. Cold-Boot Smoke-Test Procedure

The smoke-test script is:

`scripts/cold_boot_smoke_test.py`

The script performs the following operations:

1. Checks that the required HMAC secret is configured without displaying it.
2. Validates the Docker Compose configuration.
3. Verifies that the Redis persistent volume exists before shutdown.
4. Stops the Compose services without deleting persistent volumes.
5. Starts the services again without rebuilding the images.
6. Waits for the mock
