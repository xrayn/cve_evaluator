# CVE Bot for maubot
# A plugin that provides CVE information with context-based evaluation
# This file contains the bot-specific implementation

from maubot import Plugin, MessageEvent
from mautrix.types import TextMessageEventContent, MessageType, Format
from maubot.handlers import command

# Import core evaluation logic
from .cve_evaluator import evaluate_cve, set_sla_mapping, set_critical_subnets


class CVEBot(Plugin):
    """Maubot plugin for CVE information and evaluation."""
    
    async def start(self) -> None:
        """Called when the bot starts."""
        self.log.info("CVE Bot started")
        
        # Load SLA mapping from config
        if self.config:
            sla_mapping = self.config.get("sla_mapping", {})
            if sla_mapping:
                self.log.info("Loading SLA mapping from config")
                set_sla_mapping(sla_mapping)
                self.log.info(f"Loaded {len(sla_mapping)} SLA entries")
            
            # Load critical subnets from config
            critical_subnets = self.config.get("critical_subnets", [])
            if critical_subnets:
                self.log.info("Loading critical subnets from config")
                set_critical_subnets(critical_subnets)
                self.log.info(f"Loaded {len(critical_subnets)} critical subnets")
    
    async def stop(self) -> None:
        """Called when the bot stops."""
        self.log.info("CVE Bot stopped")
    
    @command.new("cve", help="Get CVE information")
    @command.argument("cve_id", pass_raw=True, required=False)
    async def cve_command(self, evt: MessageEvent, cve_id: str = None) -> None:
        """Get CVE information and evaluation for different system contexts."""
        self.log.info(f"CVE command received from {evt.sender}")
        self.log.info(f"CVE ID: {cve_id}")
        
        if not cve_id:
            self.log.info("No CVE ID provided, showing usage")
            await evt.reply(
                "⚠️ **Usage**: `!cve <CVE-ID>`\n"
                "Example: `!cve CVE-2026-4738`"
            )
            return
        
        # Send initial response
        await evt.reply(f"🔍 Looking up **{cve_id}**... Please wait...")
        
        # Evaluate the CVE using the core evaluation logic
        result = evaluate_cve(cve_id)
        
        # Check for errors
        if "error" in result:
            await evt.reply(result["text"])
            return
        
        # Format and send response
        # Use HTML format for Matrix (rich text) with plain text fallback
        content = TextMessageEventContent(
            msgtype=MessageType.NOTICE,
            format=Format.HTML,
            body=result["text"],  # Plain text fallback
            formatted_body=result["html"]  # HTML with rich formatting
        )
        await evt.respond(content)
