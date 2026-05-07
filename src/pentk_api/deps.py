"""FastAPI dependencies."""
from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy.orm import Session

from pentk_core.config import Config, load_config
from pentk_core.db import Base, make_engine, make_session
from pentk_core.proxy import ProxyConfig


@lru_cache(maxsize=1)
def get_config() -> Config:
    return load_config()


@lru_cache(maxsize=1)
def _engine_and_factory():
    cfg = get_config()
    engine = make_engine(cfg.db_path)
    Base.metadata.create_all(engine)
    return engine, make_session(engine)


def get_session() -> Iterator[Session]:
    _, Factory = _engine_and_factory()
    with Factory() as s:
        yield s


def get_proxy() -> ProxyConfig | None:
    cfg = get_config()
    return ProxyConfig(cfg.proxy_host, cfg.proxy_port, cfg.proxy_user, cfg.proxy_pass)


def reset_caches_for_tests() -> None:
    get_config.cache_clear()
    _engine_and_factory.cache_clear()
