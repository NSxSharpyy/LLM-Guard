
import pytest

from scripts.throughput_benchmark import (
    analyze_scaling,
    generate_text,
    print_throughput_chart,
)


def test_scaling_accepts_stable_throughput():
    results = [
        {"mb_per_second": 0.04},
        {"mb_per_second": 0.045},
        {"mb_per_second": 0.05},
    ]

    result = analyze_scaling(results)

    assert result["throughput_ratio"] == 1.25
    assert result["scaling_acceptable"] is True


def test_scaling_rejects_low_throughput_retention():
    results = [
        {"mb_per_second": 0.10},
        {"mb_per_second": 0.04},
    ]

    result = analyze_scaling(results)

    assert result["throughput_ratio"] == 0.4
    assert result["scaling_acceptable"] is False


def test_scaling_rejects_empty_results():
    with pytest.raises(ValueError, match="empty"):
        analyze_scaling([])


@pytest.mark.parametrize("throughput", [0, -0.1])
def test_scaling_rejects_invalid_throughput(throughput):
    results = [
        {"mb_per_second": 0.1},
        {"mb_per_second": throughput},
    ]

    with pytest.raises(ValueError, match="positive"):
        analyze_scaling(results)


@pytest.mark.parametrize("word_count", [100, 1000, 5000, 10000])
def test_generate_text_preserves_word_count(word_count):
    import random

    text = generate_text(word_count, random.Random(23))

    assert len(text.split()) == word_count


def test_generate_text_rejects_invalid_word_count():
    import random

    with pytest.raises(ValueError, match="positive"):
        generate_text(0, random.Random(23))


def test_generate_text_rejects_invalid_pii_density():
    import random

    with pytest.raises(ValueError, match="positive"):
        generate_text(100, random.Random(23), pii_density_words=0)

def test_generate_text_rejects_too_small_word_count():
    import random

    with pytest.raises(ValueError, match="at least"):
        generate_text(1, random.Random(23))

def test_throughput_chart_displays_all_tiers(capsys):
    results = [
        {"word_count": 100, "mb_per_second": 0.012552},
        {"word_count": 1000, "mb_per_second": 0.039412},
        {"word_count": 5000, "mb_per_second": 0.040803},
        {"word_count": 10000, "mb_per_second": 0.039966},
        {"word_count": 25000, "mb_per_second": 0.043690},
        {"word_count": 50000, "mb_per_second": 0.041941},
    ]

    print_throughput_chart(results)

    output = capsys.readouterr().out

    assert "THROUGHPUT CURVE (MB/s)" in output

    for word_count in [100, 1000, 5000, 10000, 25000, 50000]:
        assert f"{word_count:>6} words" in output

    assert "#" in output
    assert "0.0437 MB/s" in output
