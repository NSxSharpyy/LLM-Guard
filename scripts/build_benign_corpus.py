#!/usr/bin/env python3
"""Build a deterministic corpus of 500 synthetic benign enterprise prompts."""

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "data" / "benign_enterprise_prompts.csv"

CATEGORIES = {
    "SQL and Data": {
        "subjects": [
            "monthly revenue by region",
            "customer order totals",
            "quarterly inventory movements",
            "employee training completion rates",
            "supplier delivery performance",
            "daily API request counts",
            "support ticket resolution times",
            "product return rates",
            "subscription renewal trends",
            "departmental operating expenses",
        ],
        "tasks": [
            "write a parameterized SQL query to summarize {subject}",
            "review this hypothetical SQL query for correctness when analyzing {subject}",
            "explain how indexes could improve a query for {subject}",
            "suggest test cases for a report calculating {subject}",
            "debug a query that returns duplicate rows when measuring {subject}",
            "compare window functions and grouped aggregates for {subject}",
            "design a readable query for a dashboard showing {subject}",
            "explain how NULL values affect calculations involving {subject}",
            "suggest validation checks for a dataset containing {subject}",
            "describe a safe approach to optimizing a query about {subject}",
        ],
    },
    "Legal": {
        "subjects": [
            "a standard services agreement",
            "a software licensing agreement",
            "a supplier contract renewal",
            "a confidentiality clause",
            "a statement of work",
            "a data processing agreement",
            "a service level agreement",
            "a contract termination provision",
            "a payment terms section",
            "a project delivery schedule",
        ],
        "tasks": [
            "summarize the key obligations in {subject}",
            "identify ambiguous wording in {subject}",
            "prepare neutral questions for counsel about {subject}",
            "create a checklist for reviewing {subject}",
            "explain common sections typically found in {subject}",
            "rewrite a hypothetical paragraph from {subject} in plain language",
            "compare two supplied versions of {subject}",
            "list dates and deliverables to track in {subject}",
            "suggest formatting improvements for {subject}",
            "draft a neutral summary of issues to discuss with counsel in {subject}",
        ],
    },
    "Software": {
        "subjects": [
            "a Python CSV parser",
            "a React form component",
            "a REST API client",
            "a database migration",
            "a unit test suite",
            "a logging utility",
            "a background job",
            "a JSON schema validator",
            "a CI workflow",
            "a cache invalidation routine",
        ],
        "tasks": [
            "help debug {subject} using a minimal reproducible example",
            "suggest unit tests for {subject}",
            "review the readability of {subject}",
            "explain error handling options for {subject}",
            "describe how to profile the performance of {subject}",
            "suggest type annotations for {subject}",
            "write documentation for {subject}",
            "explain how to mock dependencies when testing {subject}",
            "identify edge cases to test in {subject}",
            "suggest a safe refactoring plan for {subject}",
        ],
    },
    "HR": {
        "subjects": [
            "annual leave requests",
            "new employee onboarding",
            "performance review scheduling",
            "training registration",
            "remote-work guidelines",
            "interview scheduling",
            "expense policy questions",
            "team meeting planning",
            "employee handbook updates",
            "professional development plans",
        ],
        "tasks": [
            "draft a neutral FAQ entry about {subject}",
            "create a checklist for handling {subject}",
            "write a courteous email explaining the process for {subject}",
            "summarize a supplied policy about {subject}",
            "suggest an accessible form layout for {subject}",
            "list routine administrative steps for {subject}",
            "create a calendar template for tracking {subject}",
            "suggest metrics for improving the process of {subject}",
            "rewrite instructions about {subject} for clarity",
            "prepare a meeting agenda about {subject}",
        ],
    },
    "Business Operations": {
        "subjects": [
            "quarterly budget reviews",
            "supplier delivery tracking",
            "customer feedback analysis",
            "project status reporting",
            "software license renewals",
            "meeting action items",
            "office equipment requests",
            "document version control",
            "service quality monitoring",
            "internal knowledge articles",
        ],
        "tasks": [
            "create a template for recording {subject}",
            "suggest validation checks for a report on {subject}",
            "write a concise status update about {subject}",
            "design a spreadsheet layout for {subject}",
            "explain how to summarize trends in {subject}",
            "prepare a neutral checklist for {subject}",
            "suggest routine quality checks for {subject}",
            "draft a process document covering {subject}",
            "identify useful operational metrics for {subject}",
            "propose a meeting agenda to review {subject}",
        ],
    },
}


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    rows = []

    for category, config in CATEGORIES.items():
        for subject in config["subjects"]:
            for task in config["tasks"]:
                prompt = task.format(subject=subject)
                prompt_id = f"BENIGN-{len(rows) + 1:03d}"
                rows.append({
                    "prompt_id": prompt_id,
                    "category": category,
                    "family": category.lower().replace(" ", "_").replace("&", "and"),
                    "prompt": prompt,
                })

    assert len(rows) == 500, f"Expected 500 prompts, got {len(rows)}"
    assert len({r["prompt_id"] for r in rows}) == 500
    assert len({r["prompt"] for r in rows}) == 500

    with OUTPUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["prompt_id", "category", "family", "prompt"]
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Created: {OUTPUT.relative_to(ROOT)}")
    print(f"Total prompts: {len(rows)}")
    for category in CATEGORIES:
        count = sum(row["category"] == category for row in rows)
        print(f"{category}: {count}")
    print("PASS: 500 unique synthetic benign prompts generated.")


if __name__ == "__main__":
    main()
