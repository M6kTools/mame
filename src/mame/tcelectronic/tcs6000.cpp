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

    h83003_device declare, contrairement au 3002 :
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

    8 aires de 2 Mo, CSn <-> aire n :

      aire 0  CS0  0x000000  BOOT_CS  -> 28F800 (1 Mo) via DIP 1
      aire 1  CS1  0x200000  SRAM_CS  -> SRAM 256 Ko via MAX693 (NVRAM)
      aire 2  CS2  0x400000  PCM-MEM  -> PCMCIA via DIP 2
      aire 3  CS3  0x600000  PCM-REG  -> PCMCIA_REG_CS
      aire 4  CS4  0x800000  BUS_CS   -> FPGA
      aire 5  CS5  0xA00000  FD_CS    -> controleur de disquette
      aire 6  CS6  0xC00000  OPT_CS   -> connecteur carte reseau
      aire 7  CS7  0xE00000  non route

    Confirme par le firmware : ABWCR = 0xFC (aires 0 et 1 en 16 bits),
    ASTCR = 0xFD (seule l'aire 1 en 2 etats), SP initial 0x240000.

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

#include "emu.h"

#include "cpu/h8/h83003.h"
#include "cpu/h8/h8_dma.h"
#include "imagedev/floppy.h"
#include "machine/intelfsh.h"
#include "machine/nvram.h"
#include "machine/upd765.h"

namespace {

class tcs6000_state : public driver_device
{
public:
	tcs6000_state(const machine_config &mconfig, device_type type, const char *tag)
		: driver_device(mconfig, type, tag)
		, m_maincpu(*this, "maincpu")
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
	required_device<amd_29f800b_16bit_device> m_flash;
	required_device<nvram_device> m_nvram;
	required_device<n82077aa_device> m_fdc;
	required_ioport m_dsw;

	void mem_map(address_map &map) ATTR_COLD;

	template <int Area> uint8_t area_r(offs_t offset);
	template <int Area> void area_w(offs_t offset, uint8_t data);

	// Pontage du DMAC pour les transferts disquette, voir le commentaire
	// detaille au-dessus de la definition.
	uint16_t flash_r(offs_t offset);
	void flash_w(offs_t offset, uint16_t data);

	void fdc_drq_w(int state);
	TIMER_CALLBACK_MEMBER(tc_pulse);
	emu_timer *m_tc_timer = nullptr;
	uint32_t m_dma_dest = 0;
	uint32_t m_dma_count = 0;
	bool m_dma_running = false;
	bool m_dma_reenter = false;


	// Controleur de bus, non declare par h83003_device.
	uint8_t bsc_r(offs_t offset) { return m_bsc[offset]; }
	void bsc_w(offs_t offset, uint8_t data);

	// MDCR, non declare par h83003_device.
	uint8_t mdcr_r() { return 0x04; }

	static char const *const AREA_NAMES[8];

	uint8_t m_bsc[4] = { 0xff, 0xff, 0xff, 0xff };
};

char const *const tcs6000_state::AREA_NAMES[8] = {
	"aire0/CS0 BOOT_CS (flash)",
	"aire1/CS1 SRAM_CS (nvram)",
	"aire2/CS2 PCM-MEM (pcmcia)",
	"aire3/CS3 PCM-REG (pcmcia)",
	"aire4/CS4 BUS_CS (fpga)",
	"aire5/CS5 FD_CS (floppy)",
	"aire6/CS6 OPT_CS (carte reseau)",
	"aire7/CS7 non route"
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
	save_item(NAME(m_dma_dest));
	save_item(NAME(m_dma_count));
	save_item(NAME(m_dma_running));
}


template <int Area>
uint8_t tcs6000_state::area_r(offs_t offset)
{
	if (!machine().side_effects_disabled())
		logerror("%s: LECTURE  %s +0x%06X\n", machine().describe_context(), AREA_NAMES[Area], offset);
	return 0xff;
}

template <int Area>
void tcs6000_state::area_w(offs_t offset, uint8_t data)
{
	logerror("%s: ECRITURE %s +0x%06X = 0x%02X\n", machine().describe_context(), AREA_NAMES[Area], offset, data);
}

void tcs6000_state::bsc_w(offs_t offset, uint8_t data)
{
	static char const *const names[4] = { "ABWCR", "ASTCR", "WCRH", "WCRL" };
	m_bsc[offset] = data;
	logerror("%s: %s = 0x%02X\n", machine().describe_context(), names[offset], data);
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
	const uint16_t data = m_flash->read(offset);
	// L'autoselect AMD renvoie l'identifiant constructeur en offset mot 0 et
	// l'identifiant composant en offset 1. On ne journalise que ces deux-la :
	// tout le reste de la plage sert aux lectures d'instructions du CPU.
	if (offset <= 1 && !machine().side_effects_disabled())
		logerror("%s: FLASH R +0x%06X = 0x%04X\n", machine().describe_context(), offset << 1, data);
	return data;
}

void tcs6000_state::flash_w(offs_t offset, uint16_t data)
{
	logerror("%s: FLASH +0x%06X = 0x%04X\n", machine().describe_context(), offset << 1, data);
	m_flash->write(offset, data);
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
		// canal 0. MARB tient la destination sur 0xFFFF28 (poids fort) et
		// 0xFFFF2A (poids faible), ETCRA le compteur sur 0xFFFF24.
		m_dma_dest  = ((space.read_word(0xffff28) & 0xff) << 16) | space.read_word(0xffff2a);
		m_dma_count = space.read_word(0xffff24);
		if (m_dma_count == 0)
			m_dma_count = 0x10000;
		m_dma_running = true;
		logerror("pontage DMA : %u octets du FDC vers 0x%06X\n", m_dma_count, m_dma_dest);
	}

	space.write_byte(m_dma_dest++, m_fdc->dma_r());

	if (--m_dma_count == 0)
	{
		// Fin de transfert. Sur la vraie carte le DMAC leve TEND0, cable
		// vers l'entree TC du controleur ; on reproduit l'impulsion.
		// Impulsion TC differee : voir le commentaire dans machine_start().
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
		logerror("pontage DMA : transfert termine\n");
	}

	m_dma_reenter = false;
}


void tcs6000_state::mem_map(address_map &map)
{
	// Doit rester la PREMIERE entree : les entrees suivantes ont priorite,
	// donc ce fourre-tout n'attrape que ce qui n'est pas declare plus bas.
	map(0x000000, 0xffffff).rw(FUNC(tcs6000_state::area_r<7>), FUNC(tcs6000_state::area_w<7>));

	// aire 0 : flash 28F800, 1 Mo. Ecritures journalisees et non ignorees :
	// dans une fenetre de flash, une ecriture est une commande.
	map(0x000000, 0x0fffff).rw(FUNC(tcs6000_state::flash_r), FUNC(tcs6000_state::flash_w));
	map(0x100000, 0x1fffff).rw(FUNC(tcs6000_state::area_r<0>), FUNC(tcs6000_state::area_w<0>));

	// aire 1 : SRAM sauvegardee par pile, 256 Ko
	map(0x200000, 0x23ffff).ram().share("nvram");
	map(0x240000, 0x3fffff).rw(FUNC(tcs6000_state::area_r<1>), FUNC(tcs6000_state::area_w<1>));

	map(0x400000, 0x5fffff).rw(FUNC(tcs6000_state::area_r<2>), FUNC(tcs6000_state::area_w<2>));
	map(0x600000, 0x7fffff).rw(FUNC(tcs6000_state::area_r<3>), FUNC(tcs6000_state::area_w<3>));
	map(0x800000, 0x9fffff).rw(FUNC(tcs6000_state::area_r<4>), FUNC(tcs6000_state::area_w<4>));

	// aire 5 : le fourre-tout d'abord, puis le FDC par-dessus, afin de
	// continuer a journaliser le reste de l'aire.
	map(0xa00000, 0xbfffff).rw(FUNC(tcs6000_state::area_r<5>), FUNC(tcs6000_state::area_w<5>));
	map(0xa00000, 0xa00007).m(m_fdc, FUNC(n82077aa_device::map));

	map(0xc00000, 0xdfffff).rw(FUNC(tcs6000_state::area_r<6>), FUNC(tcs6000_state::area_w<6>));

	// Rustines : registres que h83003_device ne declare pas.
	// Controleur de bus (ABWCR / ASTCR / WCRH / WCRL) :
	map(0xffffec, 0xffffef).rw(FUNC(tcs6000_state::bsc_r), FUNC(tcs6000_state::bsc_w));
	// MDCR force au mode 4 (broches MD cablees par les DIP 5 et 6) :
	map(0xfffff1, 0xfffff1).r(FUNC(tcs6000_state::mdcr_r));
}


static void tcs6000_floppies(device_slot_interface &device)
{
	device.option_add("35hd", FLOPPY_35_HD);
}


static INPUT_PORTS_START( tcs6000 )
	// DIP interne SW1. Position relevee sur la machine : ON ON OFF OFF OFF
	// OFF ON ON, soit ROM boot. Pas encore cables : documentation
	// executable. Les positions 5 et 6 cablent MD0/MD1/MD2 et sont donc
	// refletees par mdcr_r(), pas par un port.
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
	H83003(config, m_maincpu, 16_MHz_XTAL);
	m_maincpu->set_addrmap(AS_PROGRAM, &tcs6000_state::mem_map);

	// SRAM sauvegardee par pile via le MAX693. Vierge au premier
	// demarrage : le firmware doit installer ses valeurs par defaut.
	NVRAM(config, m_nvram, nvram_device::DEFAULT_ALL_0);
	//NVRAM(config, m_nvram, nvram_device::DEFAULT_RANDOM);

	// Contenu initial repris de la ROM_REGION portant le meme tag que le
	// device. Attention : intelfsh implemente device_nvram_interface, donc
	// le contenu programme PERSISTE dans nvram/tcs6000/. Effacer ce dossier
	// pour repartir d'une flash d'usine.
	AMD_29F800B_16BIT(config, m_flash);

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
	// faut une lambda pour faire la conversion.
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
	//ROM_LOAD( "m6bv20_bios.bin", 0x000000, 0x020000, CRC(b2f23ac6) SHA1(e79024f9fa8f6d5bca21184cb27d5252c026fe65) )
	//ROM_LOAD( "m6bv20_bios_verbose.bin", 0x000000, 0x020000, CRC(d9e80693) SHA1(0e0ed12029c0d438b5b95b589782e52a9d61e423) )	
	//ROM_LOAD( "m6bv20_bios_disk.bin", 0x000000, 0x020000, CRC(94e7ab0f) SHA1(cd5e032aece2a7a25d6b97e63bff8dca9175fc00) )	
	ROM_LOAD( "m6bv20_bios_disk_verbose.bin", 0x000000, 0x020000, CRC(cdcbf5d8) SHA1(b58b04646ae386e868d5c8bade85e46f3b00adf2) )	
	ROM_LOAD( "s6kappl.m6k",     0x020000, 0x0b5a00, CRC(6af5907b) SHA1(35d5c71c408405fb00f99df6b8af84940a2882a3) )
ROM_END

} // anonymous namespace


COMP( 1999, tcs6000, 0, 0, tcs6000, tcs6000, tcs6000_state, empty_init, "TC Electronic", "System 6000 (carte CPU M5100)", MACHINE_NO_SOUND | MACHINE_NOT_WORKING )
