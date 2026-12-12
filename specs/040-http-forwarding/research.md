# Design record · Authorize and forward an HTTP request

## Observed decision

`HttpProxy::handle_request` samples time, validates the target and headers, matches the route and checks JSON metadata before extraction. It records mapping failures or calls `authorize_at`. Only a permit reaches `forward_permitted_request`, which builds the origin URL, injects credentials and validates the response.

## Inferred rationale

Checking metadata after header filtering keeps the supplied JSON consistent with what the upstream receives. This restricts acceptable media types.

## Alternative and tradeoff

Checking only original headers could approve a request whose content type disappears before delivery.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
