"""Re-export API router under app.routes for unified route imports."""

from app.api.routes import router

__all__ = ["router"]
