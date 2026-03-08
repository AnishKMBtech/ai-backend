curl -X POST https://unintervening-jerri-unceremonial.ngrok-free.dev/mock-analyze \
  -H "Content-Type: application/json" \
  -d '{"sessionid": "abc123", "user_log": "POST /login HTTP/1.1 status: 401"}'