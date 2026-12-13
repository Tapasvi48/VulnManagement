from sqlalchemy import text

from app.models.line_of_business import LineOfBusiness


def test_db_fixture_can_write_and_rolls_back(db):
    db.add(LineOfBusiness(name="Harness LOB"))
    db.flush()
    assert db.query(LineOfBusiness).filter_by(name="Harness LOB").one_or_none() is not None


def test_previous_test_was_rolled_back(db):
    assert db.query(LineOfBusiness).filter_by(name="Harness LOB").one_or_none() is None


def test_client_fixture_reaches_the_app(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok" and response.json()["database"] == "ok"


def test_engine_is_the_test_database(db):
    name = db.execute(text("SELECT current_database()")).scalar_one()
    assert name == "vuln_platform_test"
