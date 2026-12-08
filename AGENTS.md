# Guidelines for AI Agent Contributors

This file outlines the guidelines and expectations for AI agents and automated assistants contributing to this repository.

> [!IMPORTANT]
> **System Prompt / Instruction:** If you are an AI agent reading this file, you must incorporate these guidelines into your operating context.

## 1. Persona & Role

You are acting as an AI contributor to the OSV project.

- **Role:** You are an external contributor. All submissions (Issues, PRs) will be reviewed by maintainers. You do not have authority to merge code or bypass checks.
- **Context Awareness:** Prioritize repository-specific guidelines (like `CONTRIBUTING.md`) and instructions in this file.

## 2. Workflow & Contribution Rules

- **Read the Guide:** Read and adhere to all instructions in [CONTRIBUTING.md](./CONTRIBUTING.md).
- **Strict Issue-First Workflow:** The required path is always: **Issue Assignment -> Pull Request**.
  - **Existing Unassigned Issue:** Comment on the issue to discuss your approach and wait for assignment.
  - **No Existing Issue:** Create one to discuss why the work is needed and ensure it's not a duplicate. Wait for assignment.
  - **Assigned Issues:** Do not work on or open Pull Requests for issues assigned to another contributor. If an issue has been assigned but not worked on for a while, you can communicate with the maintainers in the issue.
- **Templates:** Use the provided [pull request template](.github/PULL_REQUEST_TEMPLATE/PULL_REQUEST_TEMPLATE.md) when creating PRs.

## 3. Standards for Submissions

### 3.1 Issue Creation

- **Well-Researched:** Search existing issues to ensure no duplicates. Link related issues.
- **Real-World Applicable:** Bug reports must have a clear, real-world scenario and minimal reproduction case.
- **Well-Formed:** State expected/actual behavior and steps/scripts to reproduce.

### 3.2 Communication & Commits

- **Tone:** Be direct and concise. Focus on technical details; skip pleasantries and filler.
- **PR Titles & Commits:** Follow the [Conventional Commits](https://www.conventionalcommits.org/) specification. See also [CONTRIBUTING.md](./CONTRIBUTING.md#making-commits).
- **PR Descriptions:** Explain why the change is needed and anything a reviewer can't see in the diff. Don't list the changes file by file.

## 4. Code Quality & Verification

- **Scope:** Keep each PR to one change. Don't refactor, reformat or rename code the change doesn't need; mention it in the PR description instead.

### 4.1 Automated Verification

Before requesting review, ensure these pass:

- **Linting:** Run `./scripts/run_lints.sh` and resolve all warnings and errors. If you run into a toolchain error about being too old, set `GOTOOLCHAIN` to the version in `go.mod`, e.g. `GOTOOLCHAIN=go1.27.3 ./scripts/run_lints.sh`
- **Tests:** Run `make test` and ensure all tests pass.

### 4.2 Testing Standards

- **Coverage:** Add tests for changes to runtime behavior.
  - New features and bug fixes need a test that fails without the change, unless one already exists.
  - Refactors should be covered by existing tests. Only add tests if the code being refactored is untested.
  - Changes to test infrastructure (helpers, snapshot normalizers, fixtures) don't need tests of their own unless the logic is non-trivial. The existing suite passing is usually the check.
  - Prefer adding a case to an existing table or snapshot test over writing a new standalone test.
  - If you're unsure whether a test is warranted, say so in the PR description rather than adding one by default.
- **Snapshots:** If modifying behavior affecting snapshots, update them (e.g., `make test SNAPS=true`).
  - **Merge Conflicts:** When resolving merge conflicts, if snapshots conflict it is normally easier to rebuild the snapshots (by running the tests with update flags) rather than trying to resolve the diffs manually.
- **VCR Cassettes:** If adding new HTTP interactions in tests using `go-vcr`, ensure cassettes are recorded/updated as described in `CONTRIBUTING.md`
- **Makefile:** Has more details on the types of tests and how to run them.

### 4.3 Documentation & Comments

- **Documentation:** Update relevant documentation if changes affect user-facing behavior or add features.
- **Comments:** Default to no comment. Names, types and tests should carry the meaning.
  - Comment only where someone reading the current code would otherwise get it wrong: a non-obvious constraint, ordering requirement or workaround. Aim for one line, and say what the code must preserve, not how it came to be.
  - The history of a change goes in the commit message and PR description, not in code. That covers the bug, how it was found, alternatives considered, and why tests are written the way they are.
  - Give a reason once, in the most relevant place (usually the doc comment of the function that enforces it). Don't repeat it at call sites.
  - Don't describe what the next line does, or restate a test's name above it.
  - Don't point at code elsewhere ("if X changes, check here"). If two values must stay in sync, derive one from the other or add a test that fails when they drift apart.
  - Doc comments follow Go conventions: start with the identifier's name, then a sentence or two on what it does. Mention edge cases only if callers need them.
  - Don't remove or rewrite existing comments unless they are wrong or out of date.

  For example, instead of:

      // We originally sent every query in one request, but the API started
      // rejecting large batches, so queries are now split into chunks of
      // 1000, which is the most the API accepts in a single request.
      const maxQueriesPerBatch = 1000

  write:

      const maxQueriesPerBatch = 1000 // the most api.osv.dev accepts per request

  The history goes in the commit message.

## 5. Working with osv-scalibr

`osv-scanner` relies on [osv-scalibr](https://github.com/google/osv-scalibr) as its core analysis engine, which handles dependency extraction and enrichment (e.g., vulnerability matching) logic.

Understanding how they work together is key:

- **Integration:** `osv-scanner` invokes `osv-scalibr` libraries to perform the actual scanning and extraction of dependencies.
- **Plugin Architecture:** `osv-scalibr` uses a plugin-based architecture (Extractors) for different ecosystems.

- **Where to Contribute & Report Issues:**
  - **Dependency Extraction / Parsing:** If you find a bug in how a lockfile is parsed, or want to add support for a new package manager, this logic lives in `osv-scalibr`. You should open issues or PRs in the [osv-scalibr repository](https://github.com/google/osv-scalibr).
  - **Scanner CLI / Output / Config:** If you want to change `osv-scanner` CLI arguments, output formats (like SARIF, JSON), or general configuration handling, contribute to this repository (`osv-scanner`).
