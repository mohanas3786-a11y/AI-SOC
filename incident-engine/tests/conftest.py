from __future__ import annotations

import os
from typing import Any, Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

os.environ["DISABLE_AUTH"] = "true"
os.environ["DATABASE_URL"] = "sqlite://"

from app.database import Base, get_db
from app.main import app


@pytest.fixture(scope="session")
def _engine() -> Generator[Any, None, None]:
    engine = create_engine("sqlite://", echo=False, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)


@pytest.fixture(autouse=True)
def db_session(_engine: Any) -> Generator[Session, None, None]:
    connection = _engine.connect()
    transaction = connection.begin()
    session = sessionmaker(bind=connection)()

    def _override_get_db() -> Generator[Session, None, None]:
        yield session

    app.dependency_overrides[get_db] = _override_get_db
    yield session
    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
    with TestClient(app) as c:
        yield c
