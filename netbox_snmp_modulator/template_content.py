from django.conf import settings
from netbox.plugins import PluginTemplateExtension
from virtualization.models import VirtualMachine

from .views import RUN_PERM, USE_PERM, _pin_tag, device_card_enabled, object_urls, plugin_config


class DeviceModulatorCard(PluginTemplateExtension):
    """The SNMP Modulator card on the device and VM page: what NetBox already
    knows (custom fields, pin tag), plus Preview / Apply. No call to the modulator."""
    models = ["dcim.device", "virtualization.virtualmachine"]

    def right_page(self):
        user = self.context["request"].user
        device = self.context["object"]
        if not user.has_perm(USE_PERM) or not device_card_enabled(device):
            return ""
        cfg, tag = plugin_config(), _pin_tag()
        return self.render("netbox_snmp_modulator/device_card.html", extra_context={
            "mod_device": device, "mod_can_run": user.has_perm(RUN_PERM), "mod_urls": object_urls(device),
            "mod_has_ip": bool(device.primary_ip4_id),
            "mod_last_updated": device.cf.get(cfg.get("last_updated_cf")),
            "mod_auth": device.cf.get(cfg.get("auth_cf")),
            "mod_modules": device.cf.get(cfg.get("module_cf")) or [],
            "mod_interval": device.cf.get(cfg.get("interval_cf")),
            "mod_timeout": device.cf.get(cfg.get("timeout_cf")),
            "mod_fast": bool(cfg.get("fast_module_cf")),
            "mod_fast_modules": device.cf.get(cfg.get("fast_module_cf")) or [],
            "mod_fast_interval": device.cf.get(cfg.get("fast_interval_cf")),
            "mod_fast_timeout": device.cf.get(cfg.get("fast_timeout_cf")),
            "mod_pinned": bool(tag) and device.tags.filter(slug=tag).exists(),
        })


class DeviceListModulatorButton(PluginTemplateExtension):
    """SNMP Modulator button on the device and VM list: the bulk page for the
    ticked ones, or for the list's current filter when none are ticked."""
    models = ["dcim.device", "virtualization.virtualmachine"]

    def list_buttons(self):
        request = self.context["request"]
        if not request.user.has_perm(RUN_PERM):
            return ""
        params = request.GET.copy()
        # list views pass the model (an empty instance in NetBox 4.6) as "object"
        obj = self.context.get("object")
        is_vm = obj is VirtualMachine or isinstance(obj, VirtualMachine)
        if is_vm:
            params["kind"] = "vm"
        return self.render("netbox_snmp_modulator/device_list_buttons.html", extra_context={
            "mod_filter_qs": params.urlencode(), "mod_kind": "vm" if is_vm else "device",
        })


template_extensions = [DeviceModulatorCard, DeviceListModulatorButton]
