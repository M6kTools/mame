// license:BSD-3-Clause
// copyright-holders:
/***************************************************************************

    TC Electronic System 6000 / M6000 -- carte CPU H8 (M5100)

    Reverse engineering du BIOS "H8 Main" (M6bv20.ins) et de l'application
    principale (S6KAppl.M6K).
    Schema de reference : cpu-m5100-3a2.pdf

    =====================================================================
    ECARTS 3002 / 3003 -- VERIFIES SUR LA CARTE INTERNE DU DEVICE
    =====================================================================

    h83003_device declare, contrareament au 3002 :
      - un PORT C complet (0xFFFFD5 PCDDR, 0xFFFFD7 PCDR) avec un vrai
        h8_port_device : la relecture des bits en sortie fonctionne, ce qui
        etait le bug des sequences bset / bclr du firmware
      - un PORT 5 (0xFFFFC8 DDR, 0xFFFFCA donnees)
      - QUATRE canaux DMA (0xFFFF20-0xFFFF57) au lieu de deux
      - la RAM interne en 0xFFFD10-0xFFFF0F, soit 512 octets comme le 3002

    En revanche il NE declare PAS, d'ou les deux rustines qui subsistent :
      - le controleur de bus ABWCR/ASTCR/WCRH/WCRL en 0xFFFFEC-0xFFFFEF
      - MDCR en 0xFFFFF1

    Note verifiee a l'execution : la carte interne du CPU est installee
    PAR-DESSUS celle du driver. Le fourre-tout couvrant tout l'espace
    n'empeche donc pas la SCI, les ports et le DMAC de fonctionner.

    =====================================================================
    CPU
    =====================================================================

    Hitachi H8/3003 (HD6413003), H8/300H, ROMless, mode avance uniquement.
    Adressage 24 bits, vecteurs d'exception sur 4 octets, big-endian.

    MODE MCU : mode 4, etabli par les DIP par defaut du schema :
      sw1E OFF -> 5V sur MD2         -> MD2 = 1
      sw1F OFF -> MD0/MD1 a la masse -> MD0/MD1 = 0
      MD2:MD1:MD0 = 100b = mode 4 (16 Mo, bus initial 16 bits)
    Le firmware lit MDCR, masque avec 0x07 et compare a 3 pour choisir
    quelle valeur d'ABWCR ecrire. Il DOIT lire 4.

    =====================================================================
    CARTE MEMOIRE
    =====================================================================

    8 areas de 2 Mo, CSn <-> area n :

      area 0  CS0  0x000000  BOOT_CS  -> 28F800 (1 Mo) via DIP 1
      area 1  CS1  0x200000  SRAM_CS  -> SRAM 256 Ko via MAX693 (NVRAM)
      area 2  CS2  0x400000  PCM-MEM  -> PCMCIA via DIP 2
      area 3  CS3  0x600000  PCM-REG  -> PCMCIA_REG_CS
      area 4  CS4  0x800000  BUS_CS   -> FPGA
      area 5  CS5  0xA00000  FD_CS    -> controleur de disquette
      area 6  CS6  0xC00000  OPT_CS   -> connecteur carte reseau
      area 7  CS7  0xE00000  non route

    Confirme par le firmware : ABWCR = 0xFC (areas 0 et 1 en 16 bits),
    ASTCR = 0xFD (seule l'area 1 en 2 etats), SP initial 0x240000.

    Contenu de la flash :
      0x000000-0x01FFFF  BIOS "H8 Main", 128 Ko
      0x020000-0x0D59FF  application, 726 Ko. En-tete : point d'entree
                         0x0002002C, version "Appl.v.4.00", date 05/05/09.
      0x0D5A00-0x0FFFFF  libre

    =====================================================================
    CONTROLEUR DE DISQUETTE
    =====================================================================

    Identifie comme un 82077 ou compatible, pas un uPD765 d'origine :

      - disposition PC : +2 DOR (0x0C ecrit : moteur arrete, reset
        relache, interruptions autorisees), +4 MSR, +5 FIFO
      - le firmware emet la commande 0x10 (VERSION) et attend 0x90 en
        retour ; VERSION n'existe que sur les 82077 et derives
      - pilotage en DMA : PA0 porte FD_TEND, d'ou les centaines de
        lectures de registres dma:0 / dma:1 dans les logs

    L'IRQ est sur IRQ0 : le firmware fait bclr #0 sur IER (0xFFFFF5)
    avant d'attaquer le FDC. Le DRQ est cable sur le canal 0 du DMAC
    (H8_INPUT_LINE_DREQ0) et le TEND0 du H8 sur l'entree TC du 82077.

    =====================================================================
    TABLE DE DISPATCH EN RAM
    =====================================================================

    La table de vecteurs en ROM ne contient que des JMP vers une table
    miroir en RAM, a 0xFFFD10 + (vecteur x 4), ce qui rend les handlers
    reinstallables. Vidage a l'execution : tous les slots contiennent
    56 70 00 00 (RTE + deux NOP), sauf quatre :

      slot 0xFFFD3C  v11  TRAPA #3     -> 0x0046A0
      slot 0xFFFD80  v28  ITU1 IMIA    -> 0x000BCC  (tic systeme)
      slot 0xFFFDE0  v52  SCI0 erreur  -> 0x004D66
      slot 0xFFFDE4  v53  SCI0 RX      -> 0x004D14

    Le handler de TRAPA #3 en 0x46A0 fait sub.l/mov.b #2/rte : c'est le
    stub "service non installe", et le code appelant (0x19D2) traite le
    retour 2 comme une erreur fatale (code 20). C'est le point de blocage
    actuel : la couche disque n'etant jamais initialisee, elle n'installe
    jamais son vrai handler.

    =====================================================================
    LED DE FACE AVANT
    =====================================================================

    PA4 a PA7 (broches 109-112), anode cote port : un bit a 1 allume.
    Sequence observee sur PADR, quartet haut : F (les quatre, test) ->
    0 (aucune) -> E (PA7,6,5) -> C (PA7,6). Indicateur de progression a
    rebours, un voyant s'eteint par etape franchie.

    Entrees du port A (PADDR = 0xF8, donc PA0-PA2 en entree) :
      PA0  FD_TEND    fin de transfert DMA disquette
      PA1  X-DETECT   vers un connecteur de la carte mere
      PA2  SMPTE_IN   vers un connecteur de la carte mere

    PA1 conditionne une branche des 0x148. Non cable ici : a tester dans
    les deux etats pour voir si la trajectoire change.

    =====================================================================
    WATCHPOINTS UTILES (console du debugger, nombres en hexadecimal)
    =====================================================================

      sortie serie (TDR0)
        wpset ffffb3,1,w,1,{printf "%c",wpdata; g}
      activation de la SCI (SCR0)
        wpset ffffb2,1,w
      ecriture de l'IP par defaut 0xC0A801F9 = 192.168.1.249
        wpset 200000,40000,w,wpdata==0xc0,{printf "IP en %08X PC=%08X\n",wpaddr,pc; g}
      desassemblage complet vers un fichier
        dasm bios.asm,f4,1dd00

***************************************************************************/


//#define LOG_FLASH_READ
#define LOG_FLASH_WRITE

#define LOG_AERA_READ
#define LOG_AERA_WRITE

#define LOG_BCS_WRITE

#define LOG_FLOPPY


#include "emu.h"

#include "bus/rs232/rs232.h"
#include "cpu/h8/h83003.h"
#include "cpu/h8/h8_dma.h"
#include "imagedev/floppy.h"
#include "machine/eepromser.h"
#include "machine/intelfsh.h"
#include "machine/nvram.h"
#include "machine/upd765.h"

namespace {



typedef enum {
	area_flash = 0,
	area_nvram = 1,
	area_pcmcia_mem = 2,
	area_pcmcia_reg = 3,
	area_fpga = 4,
	area_floppy = 5,
	area_ethernet = 6,
	area_unknown = 7,
} area_t;


class tcs6000_state : public driver_device
{
public:
	tcs6000_state(const machine_config &mconfig, device_type type, const char *tag)
		: driver_device(mconfig, type, tag)
		, m_maincpu(*this, "maincpu")
		, m_rs232(*this, "rs232")
		, m_eeprom(*this, "eeprom")
		, m_flash(*this, "flash")
		, m_nvram(*this, "nvram")
		, m_fdc(*this, "fdc")
		, m_dsw(*this, "DSW")
	{ }

	void tcs6000(machine_config &config);

protected:
	virtual void machine_start() override ATTR_COLD;

private:
	required_device<h83003_device> m_maincpu;
	required_device<rs232_port_device> m_rs232;
	required_device<eeprom_serial_93cxx_device> m_eeprom;
	required_device<amd_29f800b_16bit_device> m_flash;
	required_device<nvram_device> m_nvram;
	required_device<n82077aa_device> m_fdc;
	required_ioport m_dsw;

	void mem_map(address_map &map) ATTR_COLD;

	template <area_t Area> uint8_t area_r(offs_t offset);
	template <area_t Area> void area_w(offs_t offset, uint8_t data);

	// Pontage du DMAC pour les transferts disquette, voir le commentarea
	// detaille au-dessus de la definition.
	// EEPROM 93C46 en Microwire, cablee sur les ports paralleles :
	//   CS  -> PC0     CLK -> PC1     DI -> PB1     DO -> PC5
	// Confirme par PCDDR = 0xDF, qui ne met que le bit 5 en entree.
	void portb_w(offs_t offset, uint8_t data, uint8_t ddr);
	void portc_w(offs_t offset, uint8_t data, uint8_t ddr);
	uint8_t portc_r();

	uint16_t flash_r(offs_t offset);
	void flash_w(offs_t offset, uint16_t data);

	void fdc_drq_w(int state);
	TIMER_CALLBACK_MEMBER(tc_pulse);
	emu_timer *m_tc_timer = nullptr;
	uint32_t m_dma_addr = 0;
	bool m_dma_write = false;
	uint32_t m_dma_count = 0;
	bool m_dma_running = false;
	bool m_dma_reenter = false;


	// Controleur de bus, non declare par h83003_device.
	uint8_t bsc_r(offs_t offset) { return m_bsc[offset]; }
	void bsc_w(offs_t offset, uint8_t data);

	// MDCR, non declare par h83003_device.
	uint8_t mdcr_read_dip_switches() { return 0x04; } //Hardcoded ON ON OFF OFF OFF OFF ON ON

	static char const *const AREA_NAMES[8];

	uint8_t m_bsc[4] = { 0xff, 0xff, 0xff, 0xff };
};

void tcs6000_state::machine_start()
{
	// tc_w() de upd765 appelle live_sync() et general_continue(), donc il ne
	// doit PAS etre invoque depuis le callback DRQ : celui-ci s'execute
	// depuis fifo_push(), a l'interieur de live_run(). Resynchroniser la
	// machine a etats pendant qu'elle est sur la pile corrompt son point de
	// controle et elle ne repart jamais. On differe donc l'impulsion.
	m_tc_timer = timer_alloc(FUNC(tcs6000_state::tc_pulse), this);

	save_item(NAME(m_bsc));
	save_item(NAME(m_dma_addr));
	save_item(NAME(m_dma_write));
	save_item(NAME(m_dma_count));
	save_item(NAME(m_dma_running));
}


char const *const tcs6000_state::AREA_NAMES[8] = {
	"area0/CS0 BOOT_CS (flash)",
	"area1/CS1 SRAM_CS (nvram)",
	"area2/CS2 PCM-MEM (pcmcia)",
	"area3/CS3 PCM-REG (pcmcia)",
	"area4/CS4 BUS_CS (fpga)",
	"area5/CS5 FD_CS (floppy)",
	"area6/CS6 OPT_CS (ethernet)",
	"area7/CS7 non route"
};


template <area_t Area>
uint8_t tcs6000_state::area_r(offs_t offset)
{
#ifdef LOG_AERA_READ
	if (!machine().side_effects_disabled())
		logerror("%s: [%s] Read from 0x%06X\n", machine().describe_context(), AREA_NAMES[Area], offset);
#endif

	return 0xff;
}

template <area_t Area>
void tcs6000_state::area_w(offs_t offset, uint8_t data)
{
#ifdef LOG_AERA_WRITE
	logerror("%s: [%s] Write 0x%02X to 0x%06X\n", machine().describe_context(), AREA_NAMES[Area], data, offset);
#endif
}

void tcs6000_state::bsc_w(offs_t offset, uint8_t data)
{
	static char const *const names[4] = { "ABWCR", "ASTCR", "WCRH", "WCRL" };
	m_bsc[offset] = data;
#ifdef LOG_BCS_WRITE
	logerror("%s: [BCS write] %s = 0x%02X\n", machine().describe_context(), names[offset], data);
#endif
}


// ---------------------------------------------------------------------
// Pontage du DMAC pour les transferts disquette
// ---------------------------------------------------------------------
//
// Le firmware programme le canal 0 du DMAC en mode adresse complete avec
// MARA = 0xA00005, c'est-a-dire qu'il fait lire le FIFO du FDC PAR SON
// ADRESSE, a travers le bus. Il n'y a pas de DACK sur cette carte, et
// h8_dma.cpp ne reserve d'ailleurs le chemin DACK qu'au mode SAE_DACK.
//
// Or dans MAME le protocole DRQ du upd765_family_device ne s'acquitte que
// par dma_r(), la voie DACK. Une lecture par l'adresse mappee renvoie du
// vide et laisse DRQ leve. Comme le canal est arme en declenchement sur
// front avec SUSPEND_AFTER_TRANSFER, il lui faut un front montant par
// octet : DRQ ne redescendant jamais, un seul octet passe, puis le
// controleur parcourt la piste entiere et signale un overrun (ST1 = 0x90).
//
// Les deux devices sont individuellement coherents, leurs conventions ne
// se rencontrent simplement pas. On effectue donc le transfert ici, en
// lisant par dma_r() qui gere le protocole -- et SANS propager la ligne au
// CPU, pour que le canal reste suspendu et ne transfere rien en double.
//
// Correctif propre a envisager en amont : soit h8_dma reconnait un acces
// DACK en mode adresse complete, soit upd765 acquitte aussi sur fifo_r.

// La flash est un vrai composant, pas une region ROM : le firmware doit
// pouvoir l'identifier par sa sequence d'autoselect, l'effacer et la
// programmer. On journalise les ecritures au passage, ce sont les commandes.
// AMD_29F800B_16BIT est l'une des quatre puces que le firmware reconnait
// (AM29F800B), en 1 Mo et 16 bits comme le 28F800 de la carte.
uint16_t tcs6000_state::flash_r(offs_t offset)
{
	uint16_t value;
	value = m_flash->read(offset);
#ifdef LOG_FLASH_READ
	logerror("%s [Flash 29F800] read at 0x%04X => 0x%02X\n", machine().describe_context(), offset << 1, value);
#endif
	// Pas de journalisation en lecture : l'identification de la puce est
	// validee (0x0001 pour AMD, 0x2258 pour l'AM29F800B) et les offsets bas
	// sont aussi ceux du vecteur de reset, donc le log se noyait. Reactiver
	// ponctuellement si besoin de revoir un autoselect.
	return value;
}

void tcs6000_state::flash_w(offs_t offset, uint16_t data)
{
#ifdef LOG_FLASH_WRITE
	logerror("%s [Flash 29F800] write 0x%02X at 0x%04X (%s)\n", machine().describe_context(), data, offset << 1);
#endif
	m_flash->write(offset, data);
}


// --- EEPROM 93C46 ---------------------------------------------------
// Le device de MAME implemente le protocole Microwire complet ; il suffit
// de router les bits. Le firmware pilote ces lignes en lecture-
// modification-ecriture, d'ou les lectures de port qu'on voyait passer.

// h8_port_device passe (0, donnee, ddr) au callback d'ecriture, ce qui
// permet de n'agir que sur les bits reellement configures en sortie.

void tcs6000_state::portb_w(offs_t offset, uint8_t data, uint8_t ddr)
{
	if (BIT(ddr, 1))
		m_eeprom->di_write(BIT(data, 1));
}

void tcs6000_state::portc_w(offs_t offset, uint8_t data, uint8_t ddr)
{
	if (BIT(ddr, 0))
		m_eeprom->cs_write(BIT(data, 0));
	if (BIT(ddr, 1))
		m_eeprom->clk_write(BIT(data, 1));
}

uint8_t tcs6000_state::portc_r()
{
	// Seul PC5 est configure en entree (PCDDR = 0xDF) ; le device de port
	// combine lui-meme ce retour avec son registre de donnees selon le DDR.
	return m_eeprom->do_read() << 5;
}


TIMER_CALLBACK_MEMBER(tcs6000_state::tc_pulse)
{
	m_fdc->tc_w(true);
	m_fdc->tc_w(false);
}


void tcs6000_state::fdc_drq_w(int state)
{
	if (!state || m_dma_reenter)
		return;

	m_dma_reenter = true;
	address_space &space = m_maincpu->space(AS_PROGRAM);

	if (!m_dma_running)
	{
		// Premiere demande du transfert : on preleve les parametres du
		// canal 0. MARA est sur 0xFFFF20 / 0xFFFF22, MARB sur 0xFFFF28 /
		// 0xFFFF2A, et ETCRA porte le compteur en 0xFFFF24.
		//
		// Le sens du transfert se deduit de celle des deux adresses qui
		// designe le FIFO du controleur : en lecture le firmware met
		// MARA = 0xA00005 et la SRAM en MARB, en ecriture c'est l'inverse.
		// Plus robuste que de decoder les bits de DTCRA / DTCRB.
		const uint32_t mara = ((space.read_word(0xffff20) & 0xff) << 16) | space.read_word(0xffff22);
		const uint32_t marb = ((space.read_word(0xffff28) & 0xff) << 16) | space.read_word(0xffff2a);
		m_dma_count = space.read_word(0xffff24);
		if (m_dma_count == 0)
			m_dma_count = 0x10000;

		m_dma_write = (marb == 0xa00005);
		m_dma_addr  = m_dma_write ? mara : marb;
		m_dma_running = true;
#ifdef LOG_FLOPPY
		logerror("%s [Floppy] DMA bridge : %s %u bytes %s 0x%06X\n", machine().describe_context(), m_dma_write ? "writing" : "reading", m_dma_count, m_dma_write ? "to":"from", m_dma_addr);
#endif		
	}

	if (m_dma_write)
		m_fdc->dma_w(space.read_byte(m_dma_addr++));
	else
		space.write_byte(m_dma_addr++, m_fdc->dma_r());

	if (--m_dma_count == 0)
	{
		// Fin de transfert. Sur la vraie carte le DMAC leve TEND0, cable
		// vers l'entree TC du controleur ; on reproduit l'impulsion.
		// Impulsion TC differee : voir le commentarea dans machine_start().
		// tc_done est par ailleurs un verrou collant que seul start_command
		// remet a zero, donc la duree de l'impulsion importe peu ; c'est le
		// contexte d'appel qui compte.
		m_tc_timer->adjust(attotime::zero);

		// On remet ETCRA a zero pour que le canal reflete l'achevement, au
		// cas ou le firmware verifie le compteur. En revanche on ne touche
		// PAS a DTCRA : y effacer DTE provoquait un "forced abort" du DMAC
		// de MAME.
		space.write_word(0xffff24, 0);

		m_dma_running = false;
#ifdef LOG_FLOPPY
		logerror("%s [Floppy] DMA : transfer finished\n", machine().describe_context());
#endif
	}

	m_dma_reenter = false;
}


void tcs6000_state::mem_map(address_map &map)
{
	// Catch all map for all undefined calls
	map(0x000000, 0xffffff).rw(FUNC(tcs6000_state::area_r<area_unknown>), FUNC(tcs6000_state::area_w<area_unknown>));

	// area 0 : flash 28F800, 1 Mo. Ecritures journalisees et non ignorees :
	// dans une fenetre de flash, une ecriture est une commande.
	map(0x000000, 0x0fffff).rw(FUNC(tcs6000_state::flash_r), FUNC(tcs6000_state::flash_w)); 											// The actual flash
	map(0x100000, 0x1fffff).rw(FUNC(tcs6000_state::area_r<area_flash>), FUNC(tcs6000_state::area_w<area_flash>)); //The area should not be used

	// area 1 : SRAM sauvegardee par pile, 256 Ko
	map(0x200000, 0x23ffff).ram().share("nvram");																																	//The actual NVRAM
	map(0x240000, 0x3fffff).rw(FUNC(tcs6000_state::area_r<area_nvram>), FUNC(tcs6000_state::area_w<area_nvram>));	//The area should not be used

	map(0x400000, 0x5fffff).rw(FUNC(tcs6000_state::area_r<area_pcmcia_mem>), 	FUNC(tcs6000_state::area_w<area_pcmcia_mem>));
	map(0x600000, 0x7fffff).rw(FUNC(tcs6000_state::area_r<area_pcmcia_reg>), 	FUNC(tcs6000_state::area_w<area_pcmcia_reg>));
	map(0x800000, 0x9fffff).rw(FUNC(tcs6000_state::area_r<area_fpga>), 				FUNC(tcs6000_state::area_w<area_fpga>));

	// area 5 : le fourre-tout d'abord, puis le FDC par-dessus, afin de
	// continuer a journaliser le reste de l'area.
	map(0xa00000, 0xbfffff).rw(FUNC(tcs6000_state::area_r<area_floppy>), FUNC(tcs6000_state::area_w<area_floppy>));		//The area should not be used
	map(0xa00000, 0xa00007).m(m_fdc, FUNC(n82077aa_device::map));																											//The actual floppy drive

	map(0xc00000, 0xdfffff).rw(FUNC(tcs6000_state::area_r<area_ethernet>), FUNC(tcs6000_state::area_w<area_ethernet>));

	// Rustines : registres que h83003_device ne declare pas.
	// Controleur de bus (ABWCR / ASTCR / WCRH / WCRL) :
	map(0xffffec, 0xffffef).rw(FUNC(tcs6000_state::bsc_r), FUNC(tcs6000_state::bsc_w));

	// MDCR force au mode 4 (broches MD cablees par les DIP 5 et 6) :
	map(0xfffff1, 0xfffff1).r(FUNC(tcs6000_state::mdcr_read_dip_switches));
}


// Reglages par defaut du peripherique serie attache. A corriger des que le
// debit reel est connu ; un ecart donnerait du charabia dans les deux sens.
static DEVICE_INPUT_DEFAULTS_START( tcs6000_terminal )
	DEVICE_INPUT_DEFAULTS( "RS232_RXBAUD",   0xff, RS232_BAUD_9600 )
	DEVICE_INPUT_DEFAULTS( "RS232_TXBAUD",   0xff, RS232_BAUD_9600 )
	DEVICE_INPUT_DEFAULTS( "RS232_DATABITS", 0xff, RS232_DATABITS_8 )
	DEVICE_INPUT_DEFAULTS( "RS232_PARITY",   0xff, RS232_PARITY_NONE )
	DEVICE_INPUT_DEFAULTS( "RS232_STOPBITS", 0xff, RS232_STOPBITS_1 )
DEVICE_INPUT_DEFAULTS_END


static void tcs6000_floppies(device_slot_interface &device)
{
	device.option_add("35hd", FLOPPY_35_HD);
}


static INPUT_PORTS_START( tcs6000 )
	// DIP interne SW1. Position relevee sur la machine : ON ON OFF OFF OFF
	// OFF ON ON, soit ROM boot. Pas encore cables : documentation
	// executable. Les positions 5 et 6 cablent MD0/MD1/MD2 et sont donc
	// refletees par mdcr_read_dip_switches(), pas par un port.
	PORT_START("DSW")
	PORT_DIPNAME( 0x01, 0x01, "1: BOOT_CS -> FLASH_CS (ROM boot)" )         PORT_DIPLOCATION("SW1:1")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x01, DEF_STR( On ) )
	PORT_DIPNAME( 0x02, 0x02, "2: PCM-MEM -> PCMCIA_MEM_CS" )               PORT_DIPLOCATION("SW1:2")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x02, DEF_STR( On ) )
	PORT_DIPNAME( 0x04, 0x00, "3: BOOT_CS -> FPGA PCM_BUS_CS (CARD boot)" ) PORT_DIPLOCATION("SW1:3")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x04, DEF_STR( On ) )
	PORT_DIPNAME( 0x08, 0x00, "4: PCM-MEM -> FLASH_CS (CARD boot)" )        PORT_DIPLOCATION("SW1:4")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x08, DEF_STR( On ) )
	PORT_DIPNAME( 0x40, 0x40, "7: SRAM_CS -> SRAM" )                        PORT_DIPLOCATION("SW1:7")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x40, DEF_STR( On ) )
	PORT_DIPNAME( 0x80, 0x80, "8: FLASH_CS -> FLASH" )                      PORT_DIPLOCATION("SW1:8")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x80, DEF_STR( On ) )
INPUT_PORTS_END


void tcs6000_state::tcs6000(machine_config &config)
{
	//H83003(config, m_maincpu, 16_MHz_XTAL);
	H83003(config, m_maincpu, 14'131'200);   // au lieu de 16_MHz_XTAL for 9600 bps
	m_maincpu->set_addrmap(AS_PROGRAM, &tcs6000_state::mem_map);

	// SRAM sauvegardee par pile via le MAX693. Vierge au premier
	// demarrage : le firmware doit installer ses valeurs par defaut.
	NVRAM(config, m_nvram, nvram_device::DEFAULT_ALL_0);

	// Contenu initial repris de la ROM_REGION portant le meme tag que le
	// device. Attention : intelfsh implemente device_nvram_interface, donc
	// le contenu programme PERSISTE dans nvram/tcs6000/. Effacer ce dossier
	// pour repartir d'une flash d'usine.
	AMD_29F800B_16BIT(config, m_flash);

	// EEPROM 93C46, 1 Kbit. L'organisation 64 x 16 est la plus courante ;
	// si le compte d'impulsions d'horloge du firmware ne colle pas,
	// essayer EEPROM_93C46_8BIT (128 x 8).
	EEPROM_93C46_16BIT(config, m_eeprom);

	// SCI0 vers le port serie DIN 7 / JP3.
	// Le firmware emet en scrutation (TIE reste a zero dans SCR0) mais
	// arme le vecteur 53, donc la RECEPTION est sous interruption : il y a
	// une interface de commande a explorer de ce cote.
	//
	RS232_PORT(config, m_rs232, default_rs232_devices, nullptr);
	m_maincpu->write_sci_tx<0>().set(m_rs232, FUNC(rs232_port_device::write_txd));
	m_rs232->rxd_handler().set(m_maincpu, FUNC(h83003_device::sci_rx_w<0>));

	// Debit a ajuster une fois SMR0 et BRR0 releves. Formule du H8 en
	// asynchrone : phi / (64 * 2^(2n-1) * (N+1)), avec phi = 16 MHz, n les
	// deux bits bas de SMR0 et N le contenu de BRR0.
	m_rs232->set_option_device_input_defaults("terminal",
			DEVICE_INPUT_DEFAULTS_NAME(tcs6000_terminal));
	m_rs232->set_option_device_input_defaults("null_modem",
			DEVICE_INPUT_DEFAULTS_NAME(tcs6000_terminal));

	m_maincpu->write_portb().set(FUNC(tcs6000_state::portb_w));
	m_maincpu->write_portc().set(FUNC(tcs6000_state::portc_w));
	m_maincpu->read_portc().set(FUNC(tcs6000_state::portc_r));

	// =================================================================
	// FDC 82077 -- disposition PC confirmee par le firmware
	// =================================================================
	// +2 DOR (0x0C ecrit : moteur arrete, reset relache, interruptions
	// autorisees), +4 MSR, +5 FIFO. Le firmware emet la commande 0x10
	// (VERSION) et attend 0x90, ce qui exclut un uPD765 d'origine.
	N82077AA(config, m_fdc, 24_MHz_XTAL);

	// IRQ0 : le firmware fait bclr #0 sur IER (0xFFFFF5) avant d'attaquer
	// le FDC.
	m_fdc->intrq_wr_callback().set_inputline(m_maincpu, 0);

	// DRQ : on ne le propage PAS au canal 0 du DMAC. Le transfert est
	// effectue par fdc_drq_w(), pour la raison detaillee au-dessus de cette
	// fonction. Pour revenir au cablage direct :
	//     m_fdc->drq_wr_callback().set_inputline(m_maincpu, H8_INPUT_LINE_DREQ0);
	m_fdc->drq_wr_callback().set(FUNC(tcs6000_state::fdc_drq_w));

	// TEND0 du H8 vers l'entree TC du 82077. C'est le sens correct : PA0
	// porte FD_TEND, qui est une fonction alternative de sortie du DMAC et
	// non une entree, malgre PADDR = 0xF8. Le H8 signale donc la fin de
	// transfert au controleur.
	// tc_w prend un bool, alors qu'un devcb_write_line exige une signature
	// void(int) : on ne peut donc pas le passer directement en delegue, il
	// faut une lambda pour farea la conversion.
	// Note : avec le pontage actif, le DMAC ne decompte jamais et ne leve
	// donc jamais TEND0 ; c'est fdc_drq_w() qui pulse tc_w. On conserve le
	// cablage pour le jour ou le pontage deviendra inutile.
	m_maincpu->tend0().set([this] (int state) { m_fdc->tc_w(state != 0); });

	// Deux connecteurs. Le firmware adresse l'UNITE 1 dans ses commandes
	// SEEK et READ DATA (premier octet de parametre = 0x01), ce qui est
	// coherent avec un lecteur unique straple en DS1 sur nappe droite --
	// le suffixe -C429 du FD-235HF designe justement une configuration de
	// cavaliers. On declare les deux pour ne rien presumer : monter l'image
	// sur -flop2 pour viser fdc:1.
	FLOPPY_CONNECTOR(config, "fdc:0", tcs6000_floppies, "35hd",
			floppy_image_device::default_pc_floppy_formats);
	FLOPPY_CONNECTOR(config, "fdc:1", tcs6000_floppies, "35hd",
			floppy_image_device::default_pc_floppy_formats);
}


ROM_START( tcs6000 )
	// 28F800 = 8 Mbit = 1 Mo. Le tag doit correspondre a celui du device
	// flash pour qu'intelfsh y prenne son contenu initial.
	ROM_REGION16_BE( 0x100000, "flash", ROMREGION_ERASEFF )
	ROM_LOAD( "m6bv20_bios.bin", 0x000000, 0x020000, CRC(b2f23ac6) SHA1(e79024f9fa8f6d5bca21184cb27d5252c026fe65) )
	ROM_LOAD( "s6kappl.m6k",     0x020000, 0x0b5a00, CRC(6af5907b) SHA1(35d5c71c408405fb00f99df6b8af84940a2882a3) )
ROM_END

} // anonymous namespace


COMP( 1999, tcs6000, 0, 0, tcs6000, tcs6000, tcs6000_state, empty_init, "TC Electronic", "System 6000 (carte CPU M5100)", MACHINE_NO_SOUND | MACHINE_NOT_WORKING )