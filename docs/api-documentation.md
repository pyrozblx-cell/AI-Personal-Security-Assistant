# API

## GET `/api/health`
Returns application health and version.

## POST `/api/analyze`
Example request:
```json
{
  "content": "Urgent: verify your account now",
  "content_type": "message"
}
```

`content_type` must be `url` or `message`. `content` must contain 1–10,000 characters.

The response includes:
- `risk_level`: `low`, `medium` or `high`
- `score`: heuristic score from 0 to 100
- `findings`: reasons that contributed to the score
- `disclaimer`: limitations of the result
