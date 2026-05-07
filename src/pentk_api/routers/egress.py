from fastapi import APIRouter, Depends

from pentk_api.deps import get_proxy
from pentk_api.schemas import EgressCheckOut
from pentk_core.proxy import ProxyConfig
from pentk_runner.egress_check import check_egress

router = APIRouter()


@router.get("/egress/check", response_model=EgressCheckOut)
def egress_check(proxy: ProxyConfig | None = Depends(get_proxy)) -> EgressCheckOut:
    result = check_egress(proxy)
    return EgressCheckOut(
        direct_ip=result.direct_ip,
        privado_ip=result.privado_ip,
        privado_ok=result.privado_ok,
        tunnel_leaks=result.tunnel_leaks,
        banner=result.banner(),
    )
