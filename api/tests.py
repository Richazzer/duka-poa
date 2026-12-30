from decimal import Decimal

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.test import TestCase
from rest_framework.test import APIClient

from .models import BusinessProfile, Product, Sale


class SecurityFixesTests(TestCase):
    """Run with: DJANGO_DEBUG=true python manage.py test api"""

    def setUp(self):
        User = get_user_model()
        self.owner = User.objects.create_user(username='owner@example.com', email='owner@example.com', password='Strong-pass-123')
        self.client = APIClient()
        self.client.force_authenticate(self.owner)
        self.soap = Product.objects.create(user=self.owner, name='Sabuni', price=Decimal('1000'), stock=10)

    def set_pin(self, pin='1234'):
        profile, _ = BusinessProfile.objects.get_or_create(user=self.owner)
        profile.owner_pin_hash = make_password(pin)
        profile.save()

    # Login must never set a password on an account that has none.
    def test_login_does_not_set_password_for_google_account(self):
        User = get_user_model()
        google_user = User.objects.create(username='g@example.com', email='g@example.com')
        google_user.set_unusable_password()
        google_user.save()

        res = APIClient().post('/api/v1/auth/login/', {'email': 'g@example.com', 'password': 'anything'}, format='json')

        self.assertEqual(res.status_code, 400)
        google_user.refresh_from_db()
        self.assertFalse(google_user.has_usable_password())

    # The server works out the total from its own prices.
    def test_sale_total_comes_from_server_prices(self):
        res = self.client.post('/api/v1/sales/', {
            'total_amount': 1,
            'payment_method': 'Cash',
            'items': [{'id': self.soap.id, 'quantity': 3, 'price': 1}],
        }, format='json')

        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.data['total_amount'], 3000.0)
        self.soap.refresh_from_db()
        self.assertEqual(self.soap.stock, 7)

    def test_negative_quantity_is_rejected(self):
        res = self.client.post('/api/v1/sales/', {
            'items': [{'id': self.soap.id, 'quantity': -5}],
        }, format='json')

        self.assertEqual(res.status_code, 400)
        self.soap.refresh_from_db()
        self.assertEqual(self.soap.stock, 10)

    def test_discount_needs_pin_when_set(self):
        self.set_pin()
        sale = {'discount': 500, 'items': [{'id': self.soap.id, 'quantity': 1}]}

        no_pin = self.client.post('/api/v1/sales/', sale, format='json')
        wrong = self.client.post('/api/v1/sales/', sale, format='json', HTTP_X_OWNER_PIN='0000')
        right = self.client.post('/api/v1/sales/', sale, format='json', HTTP_X_OWNER_PIN='1234')

        self.assertEqual(no_pin.status_code, 403)
        self.assertEqual(no_pin.data['code'], 'pin_required')
        self.assertEqual(wrong.status_code, 403)
        self.assertEqual(wrong.data['code'], 'pin_invalid')
        self.assertEqual(right.status_code, 201)
        self.assertEqual(right.data['total_amount'], 500.0)

    def test_pin_locks_after_five_wrong_tries(self):
        self.set_pin()
        for _ in range(5):
            self.client.patch(f'/api/v1/products/{self.soap.id}/', {'price': 1}, format='json', HTTP_X_OWNER_PIN='0000')

        res = self.client.patch(f'/api/v1/products/{self.soap.id}/', {'price': 1}, format='json', HTTP_X_OWNER_PIN='1234')

        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.data['code'], 'pin_locked')
        self.soap.refresh_from_db()
        self.assertEqual(self.soap.price, Decimal('1000'))

    def test_changing_pin_needs_current_pin(self):
        self.set_pin()

        bad = self.client.post('/api/v1/owner-pin/', {'current_pin': '9999', 'new_pin': '5678'}, format='json')
        good = self.client.post('/api/v1/owner-pin/', {'current_pin': '1234', 'new_pin': '5678'}, format='json')

        self.assertEqual(bad.status_code, 403)
        self.assertEqual(good.status_code, 200)

    def test_onboarding_never_shows_pin_hash(self):
        self.set_pin()

        res = self.client.get('/api/v1/onboarding/')

        self.assertNotIn('owner_pin_hash', res.data['profile'])

    def test_sales_cannot_be_edited(self):
        sale = Sale.objects.create(user=self.owner, total_amount=Decimal('1000'))

        res = self.client.patch(f'/api/v1/sales/{sale.id}/', {'total_amount': 1}, format='json')

        self.assertEqual(res.status_code, 405)
