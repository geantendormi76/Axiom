def test_core_package_importable() -> None:
    import axiom

    assert axiom.__name__ == "axiom"
