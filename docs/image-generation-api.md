# Image Generation API

Generate images from text prompts, optionally guided by one or more reference
images (image-to-image, editing, style transfer or subject-preserving
remastering). This is an asynchronous HTTP API: create a generation request,
then poll its status until the image is ready.

- **Base URL:** `http://127.0.0.1:18080` (replace with the service hostname if calling remotely)
- **Authentication:** none required
- **Content type:** `application/json; charset=utf-8`

## Quick start for agents

1. `POST /v1/images/generations` with `{"prompt": "..."}` — and, when you have
   source images to condition on, a `reference_images` list (see
   [Reference images](#reference-images-img2img--editing)). Keep the returned `id`.
2. Poll `GET /v1/images/generations/{id}` every 3–5 seconds until `status` is
   `succeeded` or `failed`. Typical generation time is 30–180 seconds; allow up
   to `timeout_seconds` (server default 300 seconds) before giving up on the request.
3. When `status` is `succeeded`, download every `images[].url` promptly. Download
   links are temporary; if one has expired, poll the generation again to get a
   fresh link, then download and store the image yourself.
4. If the HTTP request itself returns an error (`4xx`/`5xx`), the generation was
   not accepted — follow the error table below. If the request was accepted but
   the generation finishes as `failed`, submit a new generation request if you
   want to try again.

One prompt per request. Each succeeded generation returns one or more generated
images. To generate several independent images, send several requests (in
parallel if desired).

## Create a generation

`POST /v1/images/generations`

### Request body

| Field | Type | Required | Description |
|---|---|---|---|
| `prompt` | string | yes | Text description of the image to generate. Non-empty, at most 8000 characters. |
| `reference_images` | array | no | Up to 3 source images to condition the generation on (img2img / editing). See [Reference images](#reference-images-img2img--editing) for accepted formats. |
| `project` | string | no | Optional label used only to group your outputs. |
| `timeout_seconds` | integer | no | Maximum time in seconds to spend on this generation. Positive integer; omit or pass `0` for the server default (300 seconds). |

### Example

```bash
curl -sS -X POST http://127.0.0.1:18080/v1/images/generations \
  -H 'Content-Type: application/json' \
  -d '{
    "prompt": "A watercolor illustration of a red fox sitting in a snowy pine forest, soft morning light",
    "project": "my-art",
    "timeout_seconds": 300
  }'
```

### Response — `202 Accepted`

```json
{
  "id": "1ae477ac-7a76-4224-b808-623e48ee41da",
  "status": "processing",
  "created_at": "2026-12-19T04:48:13.346Z",
  "images": []
}
```

The `id` identifies this generation; use it to poll for the result. Always check
`status` rather than assuming it is still `processing`.

## Reference images (img2img / editing)

Supply one or more visual references in the optional `reference_images` field of
the create request. The generated image is then conditioned on those images in
addition to the text `prompt`.

### Accepted input forms

Each array element may be any of the following:

| Form | Example | Notes |
|---|---|---|
| Image URL | `"https://example.com/shield.png"` | Directly downloadable `http://` or `https://` URL (redirects allowed). Must return the image bytes without authentication, and be reachable when the create request is made. |
| Data URL | `"data:image/png;base64,iVBORw0KGgo..."` | Base64-encoded image with a `data:` URL prefix. |
| Base64 string | `"iVBORw0KGgo..."` | Raw base64 image bytes (whitespace ignored). Format is detected from the decoded bytes. |
| Object with URL | `{"url": "https://example.com/shield.png"}` | Same as URL form. |
| Object with base64 | `{"data": "iVBORw0KGgo...", "mime_type": "image/png"}` | `mime_type` is optional (detected from the bytes). `base64` and `b64_json` are accepted aliases for `data`. |

JSON-escaped base64 inside a JSON string is standard; newlines inside base64 are
ignored.

### Limits and formats

- At most **3** reference images per request.
- Supported formats: **PNG, JPEG, WebP**. Format is checked from the image bytes.
- Maximum **8 MB** per reference image (decoded size).
- Reference images are inputs only. They are never included in the returned
  `images` list — `images` contains only newly generated output(s).

### Field aliases

`reference_images` is the canonical field. For convenience the same values are
also accepted as:

- `images` — an array of reference inputs (same forms as above).
- `image` — a single reference input, or an array of them.

If more than one of these fields is present in one request, their entries are
combined and must total at most 3.

### How to prompt with references

Tell the API what to keep and what to change relative to the supplied images. The
reference images are already attached as visual inputs; do not try to embed the
image bytes in `prompt`.

```json
{
  "prompt": "Remaster the attached reference icon as a crisp, high-detail 2D hand-painted fantasy inventory icon. Preserve the subject, silhouette, colors, lighting, and composition; sharpen materials and fine detail. Output 1024x1024.",
  "reference_images": [
    "https://example.com/reference-shield.png"
  ],
  "project": "my-game-icons"
}
```

Other common uses:

- **Edit / restyle**: “Keep the composition and subject of the reference image, but repaint it in a watercolor style.”
- **Upscale / remaster**: “Redraw the reference at high detail while preserving layout and palette.”
- **Subject reference**: “Use the character in the attached reference image in the requested pose.”

Reference-based generation uses the same asynchronous flow: `POST` returns `202`
with an `id`; poll `GET /v1/images/generations/{id}` until `succeeded` or `failed`.

### Example with base64

```python
import base64
import json
import urllib.request

with open("reference.png", "rb") as f:
    encoded = base64.b64encode(f.read()).decode("ascii")

payload = {
    "prompt": "Remaster the attached reference icon in crisp high-detail 2D game art style, preserving its subject, colors, and composition.",
    "reference_images": [{"data": encoded, "mime_type": "image/png"}],
    "project": "my-game-icons",
}
req = urllib.request.Request(
    "http://127.0.0.1:18080/v1/images/generations",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=60) as resp:
    print(resp.read().decode())
```

## Retrieve a generation

`GET /v1/images/generations/{id}`

Returns the current state of the generation. Polling this endpoint is safe and
does not create additional images.

### Response — `200 OK`

```json
{
  "id": "1ae477ac-7a76-4224-b808-623e48ee41da",
  "status": "succeeded",
  "created_at": "2026-12-19T04:48:13.346Z",
  "images": [
    {
      "url": "http://127.0.0.1:18080/files/...?exp=...&sig=...",
      "mime_type": "image/jpeg",
      "width": 1024,
      "height": 1024,
      "bytes": 469116
    }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Generation identifier. |
| `status` | string | `processing` — still working; `succeeded` — images are available; `failed` — no image was produced. |
| `created_at` | string | Creation time, ISO 8601 / RFC 3339 UTC. |
| `images` | array | Empty until `status` is `succeeded`. Each element is described below. |
| `images[].url` | string | Temporary download URL for the image. `GET` it directly; no authentication is required. URLs expire, so download promptly. Re-poll the generation if a link has expired. |
| `images[].mime_type` | string | Image format, e.g. `image/jpeg`, `image/png` or `image/webp`. |
| `images[].width` | integer | Image width in pixels. |
| `images[].height` | integer | Image height in pixels. |
| `images[].bytes` | integer | Image file size in bytes. |
| `error` | object | Present only when `status` is `failed`: `{"type": "generation_failed", "message": "..."}`. |

### Processing

```json
{
  "id": "1ae477ac-7a76-4224-b808-623e48ee41da",
  "status": "processing",
  "created_at": "2026-12-19T04:48:13.346Z",
  "images": []
}
```

### Failed

```json
{
  "id": "1ae477ac-7a76-4224-b808-623e48ee41da",
  "status": "failed",
  "created_at": "2026-12-19T04:48:13.346Z",
  "images": [],
  "error": {
    "type": "generation_failed",
    "message": "Image generation failed. Please try again later."
  }
}
```

A `failed` status means the request was accepted but did not produce an image
(for example, no image was produced or the time limit was reached). It is not a
transport error; submit a new request to try again.

## Errors

Errors that prevent a request from being accepted or fulfilled are returned with
a non-2xx HTTP status and this JSON shape:

```json
{
  "error": {
    "type": "invalid_request",
    "message": "The \"prompt\" field must be a non-empty string."
  }
}
```

| HTTP status | `error.type` | Meaning | What the caller should do |
|---|---|---|---|
| `400 Bad Request` | `invalid_request` | Malformed JSON, missing/empty/too-long `prompt`, invalid `timeout_seconds`, too many reference images, or an invalid / unsupported / unreachable reference image. | Fix the request before retrying. |
| `404 Not Found` | `not_found` | No generation exists with that `id`. | Check the `id`. |
| `500 Internal Server Error` | `internal_error` | Unexpected service error. | Retry later with a new request. |
| `503 Service Unavailable` | `service_unavailable` | The service is temporarily unable to accept work. | Retry later with exponential backoff. |

## Complete client example (Python, standard library)

```python
import json
import time
import urllib.request

BASE_URL = "http://127.0.0.1:18080"


def generate_image(
    prompt: str,
    reference_images: list | None = None,
    poll_interval: float = 3.0,
) -> list[dict]:
    payload = {"prompt": prompt}
    if reference_images:
        payload["reference_images"] = reference_images
    req = urllib.request.Request(
        f"{BASE_URL}/v1/images/generations",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        generation = json.load(resp)

    while generation["status"] == "processing":
        time.sleep(poll_interval)
        url = f"{BASE_URL}/v1/images/generations/{generation['id']}"
        with urllib.request.urlopen(url, timeout=30) as resp:
            generation = json.load(resp)

    if generation["status"] == "failed":
        raise RuntimeError(generation["error"]["message"])

    # Temporary URLs: download each image now and save it where you want.
    saved = []
    for image in generation["images"]:
        with urllib.request.urlopen(image["url"], timeout=60) as resp:
            image["data"] = resp.read()
        saved.append(image)
    return saved


if __name__ == "__main__":
    images = generate_image(
        "Remaster the attached reference icon in crisp, high-detail 2D game art style; "
        "preserve its subject, colors, and composition.",
        reference_images=["https://example.com/reference.png"],  # or {"data": "<base64>", "mime_type": "image/png"}
    )
    for img in images:
        extension = img["mime_type"].split("/")[-1]
        path = f"output.{extension}"
        with open(path, "wb") as f:
            f.write(img["data"])
        print("saved", path, img["bytes"], "bytes")
```

## Usage notes

- **Polling:** use a 3–5 second interval. Stop as soon as `status` is `succeeded`
  or `failed`. Do not poll faster than once per second.
- **Time limits:** if `timeout_seconds` is omitted, the server default is 300
  seconds. A generation that exceeds the limit ends as `failed`.
- **Image links:** `images[].url` points directly to the image bytes. Treat it as
  short-lived; download and persist the image in your own storage. Polling the
  generation again returns a fresh download link.
- **Retries:** each `POST` creates a new generation. There is no idempotency key,
  so avoid resubmitting the same `POST` unless you intend to create another
  image. HTTP `503` and `500` responses are safe to retry with backoff.
- **Transient capacity:** if generation capacity shifts while a request is
  `processing`, the service may transparently continue the same generation; keep
  polling the existing `id` until it reaches `succeeded` or `failed` instead of
  immediately submitting a duplicate request.
- **Parallel requests:** independent requests may be sent concurrently; no
  client-side coordination is needed.
- **Reference images:** `reference_images` entries are interpreted in order and
  all supplied references are made available as visual inputs. Describe the
  desired relationship to them in `prompt` (preserve, restyle, edit, etc.). URLs
  are downloaded while the create request is being processed, so they must be
  directly reachable at that moment; base64/data-URL inputs avoid any network
  dependency. Keep each reference at or below 8 MB and at most 3 per request.
