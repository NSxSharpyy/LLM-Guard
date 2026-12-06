
from scripts import compile_technical_spec as compiler


def test_markdown_cell_escapes_pipe_characters():
    value = "left|right\nnext"

    assert compiler.markdown_cell(value) == "left&#124;right next"


def test_compiler_generates_specification(tmp_path, monkeypatch):
    output_file = tmp_path / "DLP_Technical_Specification.md"
    monkeypatch.setattr(compiler, "OUTPUT", output_file)

    result = compiler.compile_spec()

    assert result == output_file
    assert output_file.exists()
    assert output_file.stat().st_size > 0


def test_specification_contains_all_supported_entities(
    tmp_path, monkeypatch
):
    output_file = tmp_path / "specification.md"
    monkeypatch.setattr(compiler, "OUTPUT", output_file)

    compiler.compile_spec()
    content = output_file.read_text(encoding="utf-8")

    assert len(compiler.SUPPORTED_ENTITIES) == 12

    for entity in compiler.SUPPORTED_ENTITIES:
        assert f"`{entity}`" in content


def test_specification_documents_custom_recognizers(
    tmp_path, monkeypatch
):
    output_file = tmp_path / "specification.md"
    monkeypatch.setattr(compiler, "OUTPUT", output_file)

    compiler.compile_spec()
    content = output_file.read_text(encoding="utf-8")

    custom_entities = [
        "AADHAAR_CARD",
        "PAN_CARD",
        "AWS_ACCESS_KEY",
        "AWS_SECRET_KEY",
        "JWT_TOKEN",
        "INTERNAL_IPV4",
        "DB_CONNECTION_STRING",
        "PRIVATE_KEY",
    ]

    for entity in custom_entities:
        assert f"`{entity}`" in content

    assert "Custom Regex Patterns and Validation" in content
    assert "&#124;" in content


def test_specification_contains_required_sections(
    tmp_path, monkeypatch
):
    output_file = tmp_path / "specification.md"
    monkeypatch.setattr(compiler, "OUTPUT", output_file)

    compiler.compile_spec()
    content = output_file.read_text(encoding="utf-8")

    required_sections = [
        "Supported Entity Catalog",
        "Custom Regex Patterns and Validation",
        "Placeholder Nomenclature",
        "Role-Based Access Control",
        "Architecture Overview",
        "Performance Characteristics",
        "Known Limitations and Safety Boundaries",
        "Integration Contracts",
        "M1",
        "M4",
        "M6",
        "Document and OCR integration",
        "Source Documents",
    ]

    for section in required_sections:
        assert section in content


def test_specification_contains_key_policy_and_performance_details(
    tmp_path, monkeypatch
):
    output_file = tmp_path / "specification.md"
    monkeypatch.setattr(compiler, "OUTPUT", output_file)

    compiler.compile_spec()
    content = output_file.read_text(encoding="utf-8")

    assert "`Finance`" in content
    assert "`Developer`" in content
    assert "`General`" in content
    assert "900 seconds" in content
    assert "5,000 sessions" in content
    assert "0.4201 seconds" in content
    assert "0.041941 MB/s" in content


def test_specification_generation_is_deterministic(
    tmp_path, monkeypatch
):
    output_file = tmp_path / "specification.md"
    monkeypatch.setattr(compiler, "OUTPUT", output_file)

    compiler.compile_spec()
    first_generation = output_file.read_text(encoding="utf-8")

    compiler.compile_spec()
    second_generation = output_file.read_text(encoding="utf-8")

    assert first_generation == second_generation
