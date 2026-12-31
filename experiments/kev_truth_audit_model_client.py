"""Adapt a single streamed Anthropic request for KEV model annotation."""
import anthropic


class AnnotationClient:
    sdk_version = anthropic.__version__

    def __init__(self):
        self.client = anthropic.Anthropic()

    def request(self, **parameters):
        with self.client.beta.messages.stream(**parameters) as stream:
            message = stream.get_final_message()
            if getattr(message, '_request_id', None) is None:
                message._request_id = stream.request_id
            return message
