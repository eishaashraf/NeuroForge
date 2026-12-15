# Stage 1 implementation notes

## `POST /tokens` response interpretation

The Stage 1 specification gives a response example for team-token rotation but does not
define the feed or scanner response body. Following Eisha's decision recorded in room
task #4, this implementation uses the local interpretation
`{"token":{"role":"feed","day":<current_day>}}` for feed rotation and
`{"token":{"role":"scanner","day":<current_day>}}` for scanner rotation. Team
rotation retains the documented `{"token":{"team_id":"<id>","day":<current_day>}}`
shape. No success response includes the token secret.
