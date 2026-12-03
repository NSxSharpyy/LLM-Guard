# Day 25: Docker Layer Caching Optimization

## 1. Objective

Optimize the Docker build process by arranging Dockerfile instructions to maximize layer caching.

The goal is to avoid reinstalling Python dependencies and downloading the spaCy language model whenever application source code changes.

## 2. Dockerfile Optimization

The Dockerfile uses the following build order:

1. Select the Python 3.11 slim base image.
2. Set the working directory and Python environment variables.
3. Install required system dependencies.
4. Copy `requirements.txt`.
5. Install Python dependencies.
6. Download the spaCy `en_core_web_lg` model.
7. Copy the application source directories.

Application source code is copied after dependency installation and model download. This allows Docker to reuse the expensive dependency and model layers when only application code changes.

**Model choice:** The project currently uses `en_core_web_lg`. It is retained to preserve existing application behavior.

## 3. Build-Time Measurements

Measurements were performed using `scripts/measure_build_time.sh`.

| Build scenario | Measured time |
|---|---:|
| Cold build (`--no-cache`) | 97.425 seconds |
| Fully cached rebuild | 1.870 seconds |
| Application-code-only change | 1.112 seconds |

### Cold Build

The cold build took approximately 97.425 seconds.

The spaCy model download layer took approximately 53.9 seconds, while Python dependency installation took approximately 23.9 seconds.

### Fully Cached Build

The second build completed in 1.870 seconds.

Docker reused the existing cached layers, including:

- System dependency installation
- Python requirements installation
- spaCy model download
- Application source-copy layers

### Application-Code-Only Change

A temporary probe file was created inside `dlp/` to invalidate the application source-copy layer.

The build completed in 1.112 seconds.

Docker reused the system dependency, Python requirements, and spaCy model layers. Only the application source-copy layers were rebuilt.

The temporary probe file was automatically removed after the measurement.

## 4. Performance Analysis

Compared with the cold build, the fully cached rebuild was approximately 98.1% faster.

The measurements demonstrate that the Dockerfile layer ordering is effective:

- Dependency installation is not repeated for application-only changes.
- The spaCy model does not need to be downloaded again when application code changes.
- Application source changes can be rebuilt using the existing dependency cache.

These measurements demonstrate cache reuse. They are not a direct comparison against a separately measured, deliberately unoptimized Dockerfile.

## 5. Docker Compose Architecture

The current Docker Compose setup contains three services:

- `redis-day18`: Redis storage and vault backend.
- `mock-llm`: Mock upstream language model service.
- `mock-proxy`: DLP-enabled proxy service.

The DLP interceptor runs inside `mock-proxy`; it is not a separate Compose service.

The proxy waits for Redis health and the mock LLM service startup before starting.

## 6. Validation

The following checks were completed:

- Docker Compose configuration validation using `docker compose config -q`.
- Redis health verification using `redis-cli ping`.
- Mock proxy health endpoint verification.
- Mock LLM health endpoint verification.
- Containerized integration checks.
- Python compilation checks.
- Git whitespace validation.
- Individual execution of all 24 test files.

The test files were executed individually to avoid the memory exhaustion previously encountered when loading the large spaCy model repeatedly in one test process.

## 7. Conclusion

The Dockerfile now separates dependency installation, spaCy model download, and application source copying into distinct build layers.

The measured results confirm that Docker reuses expensive dependency layers during cached and application-only rebuilds.

This reduces rebuild time and avoids unnecessary dependency installation and model downloads during routine development.
