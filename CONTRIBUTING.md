# Contributing to the Simulated Log Collection Pipeline

We welcome contributions to this project! Please follow these guidelines to ensure a smooth development process.

## Getting Started

1.  Fork the repository and clone it to your local machine.
2.  Create a virtual environment: `python3 -m venv venv`
3.  Activate the virtual environment: `source venv/bin/activate`
4.  Install the dependencies: `pip install -r requirements.txt`

## Coding Standards

*   Follow the [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html).
*   Use `flake8` to check for linting errors before submitting a pull request.
*   Add docstrings to all new functions and classes.

## Testing

*   Write new tests for any new features or bug fixes.
*   Run the full test suite to ensure that your changes don't break existing functionality: `pytest`
*   Aim for a high test coverage. You can check the coverage with `pytest --cov`.

## Pull Requests

1.  Create a new branch for your changes.
2.  Make your changes and commit them with a clear and concise commit message.
3.  Push your branch to your fork.
4.  Create a pull request from your fork to the main repository.
5.  In the pull request description, explain the changes you have made and why.
