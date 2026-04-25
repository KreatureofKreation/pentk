from importlib.metadata import PackageNotFoundError, version

from fastapi import APIRouter

from pentk_api.schemas import HealthOut

router = APIRouter()


@router.get("/health", response_model=HealthOut)
def health() -> HealthOut:
    try:
        v = version("pentk")
    except PackageNotFoundError:
        v = "0.0.0+dev"
    return HealthOut(status="ok", version=v)
