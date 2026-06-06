"""Pydantic request/response schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class HealthOut(BaseModel):
    status: Literal["ok"] = "ok"
    version: str


class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    notes: Optional[str] = None


class EngagementOut(BaseModel):
    id: int
    name: str
    notes: Optional[str]
    created_at: datetime
    updated_at: datetime


class HostIn(BaseModel):
    address: str = Field(min_length=1, max_length=255)
    hostname: Optional[str] = None
    notes: Optional[str] = None


class HostOut(BaseModel):
    id: int
    engagement_id: int
    address: str
    hostname: Optional[str]
    os_guess: Optional[str]
    notes: Optional[str]
    created_at: datetime


class NmapScanArgs(BaseModel):
    target: str
    ports: Optional[str] = None
    timing: str = "T2"
    service_detect: bool = True


class ScanIn(BaseModel):
    engagement_id: int
    host_id: Optional[int] = None
    tool: Literal["nmap", "ffuf", "gobuster", "whatweb", "subfinder", "revshell", "msfvenom", "listener", "searchsploit", "wafw00f", "httpx", "nikto", "nuclei", "gau", "gowitness", "internetdb", "sqlmap", "hydra", "dalfox", "lansweep"]
    args: dict
    egress: Literal["direct", "privado"] = "privado"


class ScanOut(BaseModel):
    id: int
    engagement_id: int
    host_id: Optional[int]
    tool: str
    egress: str
    status: str
    exit_code: Optional[int]
    command: str
    started_at: Optional[datetime]
    finished_at: Optional[datetime]


class LoginIn(BaseModel):
    login_url: str
    username: str
    password: str
    username_field: str = "username"
    password_field: str = "password"
    csrf_field: Optional[str] = None
    extra: Optional[str] = None
    egress: Literal["direct", "privado"] = "privado"


class LoginOut(BaseModel):
    ok: bool
    cookie: str
    status: Optional[int] = None
    error: Optional[str] = None


class WifiImportIn(BaseModel):
    csv: str


class WifiImportOut(BaseModel):
    scan_id: int
    ap_count: int
    client_count: int


class EgressCheckOut(BaseModel):
    direct_ip: Optional[str]
    privado_ip: Optional[str]
    privado_ok: bool
    tunnel_leaks: bool
    banner: str


class LhostSuggestOut(BaseModel):
    lhost: Optional[str]


class LootIn(BaseModel):
    host_id: Optional[int] = None
    kind: Literal["cred", "hash", "token", "file", "note"]
    label: Optional[str] = None
    data: Optional[dict] = None       # serialized to data_json server-side


class LootOut(BaseModel):
    id: int
    engagement_id: int
    host_id: Optional[int]
    kind: str
    label: Optional[str]
    data: Optional[dict]
    file_path: Optional[str]
    created_at: datetime


class ScreenshotOut(BaseModel):
    id: int
    engagement_id: int
    host_id: Optional[int]
    file_path: str
    caption: Optional[str]
    created_at: datetime


class KnowledgeOut(BaseModel):
    key: str
    title: str
    html: str
