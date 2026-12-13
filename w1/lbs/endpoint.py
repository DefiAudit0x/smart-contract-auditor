"""Exact numeric loopback Ollama routes shared by configuration and evidence."""

DEFAULT_OLLAMA_PORT = 11434


def destination(port):
    if type(port) is not int or not 0 < port < 65536:
        raise ValueError('explicit valid loopback Ollama port required')
    return '127.0.0.1:{}'.format(port)


def endpoint_urls(port):
    base = 'http://' + destination(port)
    return (base + '/api/generate', base + '/api/chat')
