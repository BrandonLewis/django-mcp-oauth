from django.http import HttpResponse
from django.urls import path

from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from django_mcp_oauth.drf import OAuth2ResourceServerAuthentication
from django_mcp_oauth.urls import oauth_urlpatterns, wellknown_urlpatterns


class Protected(APIView):
    """A resource behind the package's bearer authentication."""

    authentication_classes = [OAuth2ResourceServerAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response({"user": request.user.pk})


urlpatterns = [
    path("protected", Protected.as_view()),
    path("accounts/login/", lambda request: HttpResponse("login"), name="login"),
    *wellknown_urlpatterns,
    *oauth_urlpatterns,
]
