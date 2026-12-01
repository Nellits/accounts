"""Private file operations for local development and S3-compatible production storage."""
import mimetypes
import os
from functools import lru_cache
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from fastapi import HTTPException
from fastapi.responses import FileResponse, Response


def bucket():
    name = os.getenv("UPLOAD_BUCKET")
    if not name and os.getenv("RAILWAY_ENVIRONMENT_ID"):
        raise RuntimeError("Configure a private upload bucket before starting the app")
    return name


@lru_cache
def _client():
    return boto3.client("s3", endpoint_url=os.getenv("AWS_ENDPOINT_URL_S3") or None,
                        config=Config(signature_version="s3v4", s3={"addressing_style": os.getenv("S3_ADDRESSING_STYLE", "auto")}))


def _key(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def write_file(root: Path, path: Path, data: bytes) -> None:
    key = _key(root, path)
    if bucket():
        _client().put_object(Bucket=bucket(), Key=key, Body=data,
                             ContentType=mimetypes.guess_type(path.name)[0] or "application/octet-stream")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def read_file(root: Path, path: Path) -> bytes:
    key = _key(root, path)
    if not bucket():
        return path.read_bytes()
    try:
        body = _client().get_object(Bucket=bucket(), Key=key)["Body"]
    except ClientError as error:
        if error.response["Error"]["Code"] in {"NoSuchKey", "404"}:
            raise FileNotFoundError(key) from error
        raise
    try:
        return body.read()
    finally:
        body.close()


def delete_file(root: Path, path: Path) -> None:
    key = _key(root, path)
    if bucket():
        _client().delete_object(Bucket=bucket(), Key=key)
    else:
        path.unlink(missing_ok=True)


def serve_file(root: Path, path: Path, media_type=None, headers=None):
    _key(root, path)
    headers = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", **(headers or {})}
    if not bucket() and path.is_file():
        return FileResponse(path, media_type=media_type, headers=headers)
    try:
        data = read_file(root, path)
    except FileNotFoundError as error:
        raise HTTPException(404, "File missing") from error
    return Response(data, media_type=media_type or mimetypes.guess_type(path.name)[0] or "application/octet-stream", headers=headers)
