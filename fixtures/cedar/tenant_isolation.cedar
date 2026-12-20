permit(
    principal is VerifyStack::Actor,
    action == VerifyStack::Action::"read",
    resource is VerifyStack::Resource
)
when {
    principal.active == true &&
    principal.tenant_id == resource.tenant_id
};
