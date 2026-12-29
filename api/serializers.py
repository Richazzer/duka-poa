
from rest_framework import serializers
from .models import Product, Sale, CustomerDebt, BusinessProfile

class ProductSerializer(serializers.ModelSerializer):
    class Meta:
        model = Product
        fields = '__all__'
        read_only_fields = ('user',)

    def validate_price(self, value):
        if value < 0:
            raise serializers.ValidationError('Bei haiwezi kuwa chini ya sifuri.')
        return value

    def validate_stock(self, value):
        if value < 0:
            raise serializers.ValidationError('Stock haiwezi kuwa chini ya sifuri.')
        return value


class SaleSerializer(serializers.ModelSerializer):
    class Meta:
        model = Sale
        fields = '__all__'
        read_only_fields = ('user', 'total_amount', 'discount')


class CustomerDebtSerializer(serializers.ModelSerializer):
    class Meta:
        model = CustomerDebt
        fields = '__all__'
        read_only_fields = ('user',)


class BusinessOnboardingSerializer(serializers.ModelSerializer):
    # Explicit fields so the owner PIN hash and lockout state are never
    # returned or writable through onboarding.
    class Meta:
        model = BusinessProfile
        fields = ('id', 'user', 'business_name', 'business_type', 'goals', 'is_onboarded', 'created_at')
        read_only_fields = ('user', 'is_onboarded', 'created_at')
