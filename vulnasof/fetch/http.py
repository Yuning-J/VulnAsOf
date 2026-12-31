"""Unauthenticated standard-library HTTP transport."""
from urllib.error import HTTPError
from urllib.request import Request

from vulnasof.fetch.models import HttpReply


def get_http_reply(url, headers, timeout, open_url):
    """Read one HTTP reply; HTTP status failures remain explicit reply values."""
    request = Request(url, headers=headers)
    try:
        with open_url(request, timeout=timeout) as http_stream:
            return HttpReply(http_stream.status, http_stream.read())
    except HTTPError as error:
        with error:
            return HttpReply(error.code, error.read())
