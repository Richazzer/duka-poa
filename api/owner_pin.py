"""Server-side owner PIN.

The PIN guards actions a cashier should not do alone: discounts, credit
(Deni) sales, voiding sales and changing products, prices or stock.
Only a salted hash is stored. After MAX_ATTEMPTS wrong tries the PIN is
locked for LOCK_MINUTES.

The browser sends the PIN in the X-Owner-Pin header with the guarded request.
"""
import re
from datetime import timedelta

from django.contrib.auth.hashers import check_password, make_password
from django.db import transaction
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import BusinessProfile

PIN_HEADER = 'HTTP_X_OWNER_PIN'
PIN_PATTERN = re.compile(r'^\d{4}$')
MAX_ATTEMPTS = 5
LOCK_MINUTES = 15


def _error(code, message):
    return Response({'error': message, 'code': code}, status=status.HTTP_403_FORBIDDEN)


def _verify(user, pin):
    """Check a PIN for this user. Returns None when it matches, or an error Response."""
    with transaction.atomic():
        profile, _ = BusinessProfile.objects.select_for_update().get_or_create(user=user)
        now = timezone.now()

        if profile.pin_locked_until and profile.pin_locked_until > now:
            minutes = max(1, int((profile.pin_locked_until - now).total_seconds() // 60) + 1)
            return _error('pin_locked', f'PIN imefungwa kwa sababu ya majaribio mengi. Jaribu tena baada ya dakika {minutes}.')

        if not pin:
            return _error('pin_required', 'Hatua hii inahitaji PIN ya mmiliki.')

        if PIN_PATTERN.match(pin) and check_password(pin, profile.owner_pin_hash):
            if profile.pin_failed_attempts or profile.pin_locked_until:
                profile.pin_failed_attempts = 0
                profile.pin_locked_until = None
                profile.save(update_fields=['pin_failed_attempts', 'pin_locked_until'])
            return None

        profile.pin_failed_attempts += 1
        if profile.pin_failed_attempts >= MAX_ATTEMPTS:
            profile.pin_failed_attempts = 0
            profile.pin_locked_until = now + timedelta(minutes=LOCK_MINUTES)
            profile.save(update_fields=['pin_failed_attempts', 'pin_locked_until'])
            return _error('pin_locked', f'PIN imefungwa kwa dakika {LOCK_MINUTES} baada ya majaribio {MAX_ATTEMPTS} yasiyo sahihi.')
        profile.save(update_fields=['pin_failed_attempts'])
        left = MAX_ATTEMPTS - profile.pin_failed_attempts
        return _error('pin_invalid', f'PIN ya mmiliki siyo sahihi. Umebakiza majaribio {left}.')


def has_owner_pin(user):
    profile = BusinessProfile.objects.filter(user=user).only('owner_pin_hash').first()
    return bool(profile and profile.owner_pin_hash)


def require_owner_pin(request):
    """Use in a view before a guarded action.

    Returns None when the action may go ahead, or a 403 Response to return.
    If the owner has not set a PIN yet, the action is allowed (same as before).
    """
    if not has_owner_pin(request.user):
        return None
    return _verify(request.user, (request.META.get(PIN_HEADER) or '').strip())


@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def owner_pin_view(request):
    """GET: whether a PIN is set. POST {current_pin, new_pin}: set or change it."""
    if request.method == 'GET':
        return Response({'has_pin': has_owner_pin(request.user)})

    new_pin = str(request.data.get('new_pin') or '').strip()
    if not PIN_PATTERN.match(new_pin):
        return Response({'error': 'PIN mpya lazima iwe namba 4.'}, status=status.HTTP_400_BAD_REQUEST)

    if has_owner_pin(request.user):
        current_pin = str(request.data.get('current_pin') or '').strip()
        problem = _verify(request.user, current_pin)
        if problem is not None:
            return problem

    profile, _ = BusinessProfile.objects.get_or_create(user=request.user)
    profile.owner_pin_hash = make_password(new_pin)
    profile.pin_failed_attempts = 0
    profile.pin_locked_until = None
    profile.save(update_fields=['owner_pin_hash', 'pin_failed_attempts', 'pin_locked_until'])
    return Response({'message': 'PIN ya mmiliki imehifadhiwa.', 'has_pin': True})
