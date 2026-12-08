"""Branding settings kept separate from deployment scheduling settings."""

import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..models import Role, User
from ..schemas import BrandingSettingsIn, BrandingSettingsOut
from ..deployment.settings import get_deployment_settings


router = APIRouter()


def branding_out(item) -> BrandingSettingsOut:
    return BrandingSettingsOut(
        system_name=item.system_name or "自助发布平台",
        short_name=item.short_name or "自助发布",
        system_subtitle=item.system_subtitle or "应用交付平台",
        login_slogan=item.login_slogan or "一句话，把项目安全发布到服务器",
        logo_data_url=item.logo_data_url or "",
        # Kept in the response for old clients, but it now intentionally
        # mirrors the platform logo.  There is only one brand image to manage.
        favicon_data_url=item.logo_data_url or "",
    )


@router.get("/api/branding", response_model=BrandingSettingsOut)
def read_branding(db: Session = Depends(get_db)):
    return branding_out(get_deployment_settings(db))


@router.put("/api/settings/branding", response_model=BrandingSettingsOut)
def update_branding(
    body: BrandingSettingsIn,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    allowed_image = re.compile(r"^data:image/(?:png|jpeg|webp|x-icon|vnd\.microsoft\.icon);base64,", re.I)
    if body.logo_data_url and not allowed_image.match(body.logo_data_url):
        raise HTTPException(400, "Logo 仅支持 PNG、JPG、WebP 或 ICO 图片")
    if body.logo_data_url and len(body.logo_data_url) > 2_800_000:
        raise HTTPException(413, "Logo 不能超过 2 MB")
    item = get_deployment_settings(db)
    item.system_name = body.system_name.strip()
    item.short_name = body.short_name.strip()
    item.system_subtitle = body.system_subtitle.strip()
    item.login_slogan = body.login_slogan.strip()
    item.logo_data_url = body.logo_data_url
    # Clear the retired independent icon so future reads cannot diverge.
    item.favicon_data_url = ""
    audit(db, user, "update_branding", "system", detail=item.system_name)
    db.commit()
    db.refresh(item)
    return branding_out(item)
