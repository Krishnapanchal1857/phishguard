"""Investigation scheduling entry points (docs/10 §2.7).

``inline`` runs the investigation within the request (used by tests and local smoke checks),
``background`` schedules it on FastAPI background tasks, and ``celery`` enqueues the worker task
when Celery is configured. Any failure to enqueue falls back to an in-process background task
rather than silently dropping the investigation.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from api.config import get_settings
from workflows.runner import run_investigation

logger = logging.getLogger("phishguard.dispatch")


async def schedule_investigation(background_tasks: Any, investigation_id: uuid.UUID, org_id: uuid.UUID) -> None:
    settings = get_settings()
    mode = settings.resolved_execution_mode
    if mode == "inline":
        await run_investigation(investigation_id, org_id, settings=settings)
        return
    if mode == "celery" and settings.celery_enabled:
        try:
            from workers.tasks import enqueue_investigation

            enqueue_investigation(str(investigation_id), str(org_id))
            return
        except Exception:  # noqa: BLE001 - fall back to in-process execution
            logger.exception("Celery enqueue failed; falling back to background execution")
    if background_tasks is not None:
        background_tasks.add_task(run_investigation, investigation_id, org_id)
        return
    await run_investigation(investigation_id, org_id, settings=settings)


async def schedule_resume(background_tasks: Any, investigation_id: uuid.UUID, org_id: uuid.UUID) -> None:
    """Re-enter the runner after approval decisions are persisted."""
    await schedule_investigation(background_tasks, investigation_id, org_id)


__all__ = ["schedule_investigation", "schedule_resume"]
