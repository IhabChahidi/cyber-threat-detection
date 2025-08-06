# Simulated Log Collection and ECS Normalization Pipeline

This project simulates the collection of log data from various sources, normalizes it into the Elastic Common Schema (ECS), and outputs a unified dataset ready for behavioral analysis.

## Table of Contents

- [Project Purpose](#project-purpose)
- [Project Structure](#project-structure)
- [Setup and Installation](#setup-and-installation)
- [Running the Pipeline](#running-the-pipeline)
  - [Configuration File](#configuration-file)
  - [Command-Line Arguments](#command-line-arguments)
- [Output Format](#output-format)
- [Development](#development)
  - [Running Tests](#running-tests)
  - [Linting and Security Scanning](#linting-and-security-scanning)
- [Deployment](#deployment)
  - [Docker](#docker)

## Project Purpose

The primary goal is to demonstrate a pipeline that can:
1.  **Collect Data**: Ingest logs from diverse systems (simulated here). This includes Windows Event Logs, Linux syslogs, SSH logs, and process activity.
2.  **Process Data**: Normalize and parse the collected data into a consistent schema (ECS). This makes cross-source analysis feasible.
3.  **Output Data**: Produce a structured dataset suitable for security analytics, threat hunting, or behavioral modeling.

## Project Structure

The project is organized into the following main directories and files:

-   `log_collector/`: Contains modules for collecting data from different sources.
-   `log_parser/`: Contains modules related to parsing and data transformation.
-   `output_handler/`: Contains modules for outputting the processed data.
-   `tests/`: Contains unit tests for the various components of the pipeline.
-   `main.py`: The main script to orchestrate the entire pipeline.
-   `requirements.txt`: Lists the Python dependencies for the project.
-   `pyproject.toml`: Defines project metadata and dependencies.
-   `config.yaml`: The default configuration file for the pipeline.
-   `Dockerfile`: Defines the Docker image for the application.
-   `.dockerignore`: Specifies the files to be excluded from the Docker image.
-   `README.md`: This documentation file.
-   `CONTRIBUTING.md`: Guidelines for contributing to the project.

## Setup and Installation

1.  **Clone the repository**
2.  **Create a virtual environment**
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    ```
3.  **Install dependencies**
    ```bash
    pip install -r requirements.txt
    ```

## Running the Pipeline

The main pipeline is executed using `main.py`. You can customize the behavior of the pipeline using a `config.yaml` file or by providing command-line arguments.

### Configuration File

The pipeline can be configured using a `config.yaml` file. A default `config.yaml` is provided with the project. You can create your own configuration file and specify it with the `--config` argument.

### Command-Line Arguments

Command-line arguments will override the settings in the configuration file.

-   `--config <path>`: Specifies the path to the configuration file.
    -   Default: `config.yaml`
-   `--output_file <path>`: Specifies the path for the output file.
-   `--num_process_events <number>`: Specifies the number of simulated process activity events to generate.

**Example:**

```bash
python main.py --output_file my_output.jsonl --num_process_events 50
```

## Output Format

The output is a file in JSON Lines format (`.jsonl`), where each line is a complete JSON object representing a single event normalized to the Elastic Common Schema (ECS).

## Development

### Running Tests

Unit tests are located in the `tests/` directory and can be run using `pytest`:

```bash
pytest
```

To get a test coverage report, run:

```bash
pytest --cov
```

### Linting and Security Scanning

This project uses `flake8` for linting and `bandit` for security scanning. To run the checks, use the following commands:

```bash
flake8 .
bandit -r .
```

## Deployment

### Docker

This project includes a `Dockerfile` to build a container image for the application.

**Build the Docker image:**

```bash
docker build -t log-pipeline .
```

**Run the Docker container:**

```bash
docker run -v $(pwd)/output_data:/app/output_data log-pipeline
```

This will run the pipeline with the default configuration and save the output to the `output_data` directory on your host machine.

You can also override the command-line arguments when running the container:

```bash
docker run -v $(pwd)/output_data:/app/output_data log-pipeline python main.py --num_process_events 100
```
