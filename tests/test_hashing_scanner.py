import hashlib
import os
import sys

import pytest

from checksum_charlie.hashing import ALGORITHMS, UnreadableError, hash_file
from checksum_charlie.scanner import walk_files


def test_known_vector(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    d = hash_file(f)
    assert d.digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert d.size == 3


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_all_algorithms_match_hashlib(tmp_path, alg):
    f = tmp_path / "a.bin"
    data = os.urandom(3_000_000)  # spans several chunks
    f.write_bytes(data)
    assert hash_file(f, alg).digest == hashlib.new(alg, data).hexdigest()


def test_missing_and_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path / "nope")
    with pytest.raises(UnreadableError):
        hash_file(tmp_path)


def test_bad_algorithm(tmp_path):
    f = tmp_path / "a"
    f.write_bytes(b"x")
    with pytest.raises(ValueError):
        hash_file(f, "md5")


def test_walk_excludes_and_prunes(tmp_path):
    (tmp_path / "keep.txt").write_text("1")
    (tmp_path / "skip.log").write_text("2")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "x").write_text("3")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "deep.txt").write_text("4")
    names = {os.path.relpath(p, tmp_path).replace(os.sep, "/") for p in walk_files(tmp_path, exclude=["*.log", ".git"])}
    assert names == {"keep.txt", "sub/deep.txt"}
    top = {os.path.basename(p) for p in walk_files(tmp_path, recursive=False)}
    assert "deep.txt" not in top and "keep.txt" in top


@pytest.mark.skipif(sys.platform == "win32", reason="symlink privileges")
def test_walk_skips_symlinks(tmp_path):
    real = tmp_path / "real.txt"
    real.write_text("x")
    (tmp_path / "link.txt").symlink_to(real)
    assert [os.path.basename(p) for p in walk_files(tmp_path)] == ["real.txt"]
