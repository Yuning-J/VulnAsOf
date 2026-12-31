"""Send LLM-2 annotation requests to DeepSeek's Anthropic-compatible Messages endpoint."""
import logging

import anthropic
import httpx2

BASE_URL = 'https://api.deepseek.com/anthropic'
MAX_ATTEMPTS = 3
# The SDK retries failed connections, but not a stream that stalls or drops after the response starts.
TRANSIENT_ERRORS = (anthropic.APIConnectionError, httpx2.TransportError)

LOGGER = logging.getLogger(__name__)


class EvidenceAnnotationClient:
    sdk_version = anthropic.__version__

    def __init__(self, api_key):
        self.client = anthropic.Anthropic(api_key=api_key, base_url=BASE_URL)

    def request(self, **parameters):
        """Stream one request, restarting it up to MAX_ATTEMPTS times on transport errors."""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                return self.stream(parameters)
            except TRANSIENT_ERRORS as error:
                if attempt == MAX_ATTEMPTS:
                    raise
                LOGGER.warning('Attempt %d failed (%s); restarting the request', attempt, type(error).__name__)

    def stream(self, parameters):
        with self.client.messages.stream(**parameters) as stream:
            message = stream.get_final_message()
            if getattr(message, '_request_id', None) is None:
                message._request_id = stream.request_id
            return message
