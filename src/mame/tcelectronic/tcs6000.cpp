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

// Remplit la fenetre partagee de la carte reseau d'un motif ou chaque mot
// de 16 bits contient son propre offset. Les valeurs rapportees par
// l'autotest -- version de boot, taille de flash, type -- revelent alors
// directement OU le firmware lit chaque champ. Meme methode que la sonde
// qui a permis de localiser le numero de serie dans l'EEPROM.
// A commenter une fois la cartographie faite.
//#define ETH_PROBE_PATTERN

#define LOG_ETHERNET
#define LOG_LCD


#include "emu.h"

#include <algorithm>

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
	virtual void machine_reset() override ATTR_COLD;

private:
	required_device<h83003_device> m_maincpu;
	required_device<rs232_port_device> m_rs232;
	required_device<eeprom_serial_93cxx_device> m_eeprom;
	required_device<amd_29f800b_16bit_device> m_flash;
	required_device<nvram_device> m_nvram;
	required_device<n82077aa_device> m_fdc;
	required_ioport m_dsw;

	void mem_map(address_map &map) ATTR_COLD;

	// --- un handler dedie par aire, plus un fourre-tout -----------------
	// Chacun peut evoluer vers un vrai modele sans toucher aux autres. Le
	// corps commun de journalisation est factorise dans log_read/log_write.
	uint8_t area_flash_r(offs_t offset);
	void    area_flash_w(offs_t offset, uint8_t data);
	uint8_t area_nvram_r(offs_t offset);
	void    area_nvram_w(offs_t offset, uint8_t data);
	uint8_t area_pcmcia_mem_r(offs_t offset);
	void    area_pcmcia_mem_w(offs_t offset, uint8_t data);
	uint8_t area_pcmcia_reg_r(offs_t offset);
	void    area_pcmcia_reg_w(offs_t offset, uint8_t data);
	uint8_t area_fpga_r(offs_t offset);
	void    area_fpga_w(offs_t offset, uint8_t data);
	uint8_t area_floppy_r(offs_t offset);
	void    area_floppy_w(offs_t offset, uint8_t data);
	uint8_t area_ethernet_r(offs_t offset);
	void    area_ethernet_w(offs_t offset, uint8_t data);
	uint8_t catchall_r(offs_t offset);
	void    catchall_w(offs_t offset, uint8_t data);

	void log_read(area_t area, offs_t offset);
	void log_write(area_t area, offs_t offset, uint8_t data);

	// --- carte reseau (aire 6) ------------------------------------------
	// La vraie carte est un sous-systeme autonome : un NET+ARM de
	// NETSilicon executant pSOS+ depuis sa propre flash de 4 Mo. On ne
	// l'emule pas, on se contente de satisfaire la poignee de main que le
	// H8 attend, decodee en 0x008C90 du BIOS :
	//   - relachement du reset sur P6 bit 2
	//   - attente de 0xDEADBABE a l'adresse pointee par 0x2204CC
	//   - delai de garde de 3000 tics
	// Le reste de la fenetre se comporte comme de la memoire partagee, ce
	// qui devrait aussi faire passer le test annonce par la chaine
	// "Ethernet interface write/read test OK".
	// La carte reelle est un NET+ARM avec sa propre RAM, donc la fenetre
	// partagee est vraisemblablement bien plus large que ce que le firmware
	// touche. On la dimensionne large pour que le test ecriture/lecture
	// aboutisse, quel que soit l'offset qu'il emploie.
	static constexpr unsigned ETH_WINDOW = 0x10000;

	// Boite aux lettres, decodee en 0x008D82 du BIOS. L'hote depose une
	// commande dans le mot a +0x4C avec le bit 15 pose, la carte la traite
	// puis efface ce bit, et l'hote lit le resultat dans le mot a +0x4E.
	// Delai de garde de 6000 tics, apres quoi le firmware rend 0xFFFF.
	static constexpr offs_t ETH_CMD    = 0x004c;
	static constexpr offs_t ETH_RESULT = 0x004e;
	void eth_reset_window();
	void eth_put_word(offs_t offset, uint16_t value)
	{
		m_eth_ram[offset]     = (value >> 8) & 0xff;
		m_eth_ram[offset + 1] = value & 0xff;
	}
	void port6_w(offs_t offset, uint8_t data, uint8_t ddr);
	uint8_t m_eth_ram[ETH_WINDOW] = { 0 };
	bool m_eth_reset_state = false;

	// --- afficheur de face avant ----------------------------------------
	// La M6000 n'en a pas, mais son firmware reprend le code de la M5000
	// qui en possede un, et continue de le piloter. Son interface
	// materielle est inconnue, donc ce modele sert a deux choses :
	//  - lcd_sniff() accumule les caracteres imprimables ecrits dans les
	//    aires non identifiees et restitue les lignes dans le log, ce qui
	//    revelera OU l'afficheur est cable ;
	//  - une fois l'adresse connue, router cette plage vers lcd_w() et
	//    retirer le renifleur.
	// La largeur de 40 colonnes est etablie : la routine d'ecretage de
	// l'application compare a 0x28, et la chaine de remplissage du BIOS en
	// 0xCD1E contient exactement quarante espaces.
	static constexpr unsigned LCD_COLUMNS = 40;
	// Longueur minimale avant de rapporter une ligne. Un test memoire ecrit
	// des octets isoles qui se trouvent etre imprimables ; un afficheur
	// recoit des suites. Ce seuil elimine les premiers.
	static constexpr unsigned LCD_MIN_RUN = 4;
	void lcd_w(offs_t offset, uint8_t data);
	void lcd_sniff(area_t area, offs_t offset, uint8_t data);
	void lcd_putchar(uint8_t data);
	void lcd_flush();
	char m_lcd_line[LCD_COLUMNS + 1] = { 0 };
	unsigned m_lcd_pos = 0;
	area_t m_lcd_area = area_unknown;
	offs_t m_lcd_start = 0;
	offs_t m_lcd_last = 0;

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
	save_item(NAME(m_eth_ram));
	save_item(NAME(m_eth_reset_state));
	save_item(NAME(m_lcd_pos));
}


void tcs6000_state::machine_reset()
{
	eth_reset_window();
	m_lcd_pos = 0;
	m_lcd_line[0] = '\0';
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


// ---------------------------------------------------------------------
// Journalisation commune des aires
// ---------------------------------------------------------------------

void tcs6000_state::log_read(area_t area, offs_t offset)
{
#ifdef LOG_AERA_READ
	if (!machine().side_effects_disabled())
		logerror("%s: [%s] Read from 0x%06X\n", machine().describe_context(), AREA_NAMES[area], offset);
#endif
}

void tcs6000_state::log_write(area_t area, offs_t offset, uint8_t data)
{
#ifdef LOG_AERA_WRITE
	logerror("%s: [%s] Write 0x%02X to 0x%06X\n", machine().describe_context(), AREA_NAMES[area], data, offset);
#endif
}


// ---------------------------------------------------------------------
// Un handler par aire
// ---------------------------------------------------------------------
//
// Aire 0, moitie haute : le 28F800 ne fait qu'1 Mo alors que l'aire en
// couvre 2. Rien ne repond ici -- sauf si la puce ne decode pas ses
// lignes d'adresse hautes et se replique, ce que le log revelerait.

uint8_t tcs6000_state::area_flash_r(offs_t offset)
{
	log_read(area_flash, offset);
	return 0xff;
}

void tcs6000_state::area_flash_w(offs_t offset, uint8_t data)
{
	log_write(area_flash, offset, data);
}

// Aire 1, au-dela des 256 Ko de SRAM reellement peuples. Un debordement
// ici serait un bug du firmware ou une SRAM plus grande que prevu.

uint8_t tcs6000_state::area_nvram_r(offs_t offset)
{
	log_read(area_nvram, offset);
	return 0xff;
}

void tcs6000_state::area_nvram_w(offs_t offset, uint8_t data)
{
	log_write(area_nvram, offset, data);
}

// Aires 2 et 3 : carte PCMCIA, memoire et registres. Non modelisee.
// C'est le "Card error :" qu'on obtenait quand le firmware s'y adressait.

uint8_t tcs6000_state::area_pcmcia_mem_r(offs_t offset)
{
	log_read(area_pcmcia_mem, offset);
	return 0xff;
}

void tcs6000_state::area_pcmcia_mem_w(offs_t offset, uint8_t data)
{
	log_write(area_pcmcia_mem, offset, data);
	lcd_sniff(area_pcmcia_mem, offset, data);
}

uint8_t tcs6000_state::area_pcmcia_reg_r(offs_t offset)
{
	log_read(area_pcmcia_reg, offset);
	return 0xff;
}

void tcs6000_state::area_pcmcia_reg_w(offs_t offset, uint8_t data)
{
	log_write(area_pcmcia_reg, offset, data);
	lcd_sniff(area_pcmcia_reg, offset, data);
}

// Aire 4 : le FPGA. Registres releves a ce jour, tous encore inconnus :
//   +0x000030   lu par l'application
//   +0x000200   ecrit des l'init, avant meme la somme de controle
//   +0x000300   ecrit avant l'init du controleur de disquette
//   +0x0000FC a +0x0000FF   quatre octets lus par le BIOS ET l'appli,
//                           probablement un identifiant de version --
//                           cf. la chaine "FPGA Version %d.%02d"

uint8_t tcs6000_state::area_fpga_r(offs_t offset)
{
	log_read(area_fpga, offset);
	return 0xff;
}

void tcs6000_state::area_fpga_w(offs_t offset, uint8_t data)
{
	log_write(area_fpga, offset, data);
	lcd_sniff(area_fpga, offset, data);
}

// Aire 5, au-dela des huit registres du 82077, qui sont mappes par
// dessus. Ce handler ne devrait jamais se declencher.

uint8_t tcs6000_state::area_floppy_r(offs_t offset)
{
	log_read(area_floppy, offset);
	return 0xff;
}

void tcs6000_state::area_floppy_w(offs_t offset, uint8_t data)
{
	log_write(area_floppy, offset, data);
}

// Aire 7 et tout le reste : rien n'est route sur CS7, et un bus flottant
// vaut 0xFF. Ce fourre-tout attrape aussi tout ce qui echappe aux plages
// declarees plus bas, ce qui en fait notre instrument de decouverte.

uint8_t tcs6000_state::catchall_r(offs_t offset)
{
	log_read(area_unknown, offset);
	return 0xff;
}

void tcs6000_state::catchall_w(offs_t offset, uint8_t data)
{
	log_write(area_unknown, offset, data);
	lcd_sniff(area_unknown, offset, data);
}


// ---------------------------------------------------------------------
// Carte reseau -- poignee de main minimale
// ---------------------------------------------------------------------

void tcs6000_state::eth_reset_window()
{
#ifdef ETH_PROBE_PATTERN
	// Motif de sonde : le mot big-endian a l'offset pair N vaut N, ce qui
	// fait que toute valeur rapportee par l'autotest est en realite une
	// ADRESSE. On ne surcharge rien d'autre que la signature, pour ne pas
	// polluer la lecture -- c'est l'erreur commise au premier essai, ou une
	// MAC placee a l'offset 4 masquait la version de boot.
	for (unsigned i = 0; i + 1 < ETH_WINDOW; i += 2)
	{
		m_eth_ram[i]     = (i >> 8) & 0xff;
		m_eth_ram[i + 1] = i & 0xff;
	}
#else
	std::fill(std::begin(m_eth_ram), std::end(m_eth_ram), 0x00);
#endif

	// Signature attendue par le BIOS en 0x008C90 : il lit un long mot a
	// l'adresse pointee par 0x2204CC et le compare a 0xDEADBABE. Confirme
	// par le log, quatre lectures depuis 0x008CDC aux offsets 0 a 3.
	m_eth_ram[0] = 0xDE;
	m_eth_ram[1] = 0xAD;
	m_eth_ram[2] = 0xBA;
	m_eth_ram[3] = 0xBE;

#ifndef ETH_PROBE_PATTERN
	// Contenu du bloc d'identification, entierement cartographie par la
	// sonde. Les valeurs reproduisent ce qu'annonce une machine reelle :
	//
	//   Ethernet Boot Ver. 2.1
	//   Ethernet Flash Size 4096 Kb Type 0004:225b
	//   Ethernet Appl.  : Shell
	//   Date (DD.MM.YY) : 28.02.11
	//   Version         : 8.10

	// Version du chargeur de la carte, deux octets lus separement par les
	// routines en 0x009C46 / 0x009C3E et 0x00AA74 / 0x00AA6C.
	m_eth_ram[0x04] = 2;
	m_eth_ram[0x05] = 1;

	// Taille de la flash embarquee : un compteur d'octets sur 32 bits, mot
	// de poids fort en 0x08 et de poids faible en 0x0A, tous deux lus par
	// 0x00AAB8. Le firmware l'affiche divise par 1024.
	//   0x0008000A octets = 524298  ->  512 Ko   (mesure avec la sonde)
	//   0x00000010 octets =     16  ->    0 Ko   (mesure de controle)
	// Donc 4 Mo pile pour retrouver les 4096 Ko de la machine reelle.
	eth_put_word(0x08, 0x0040);
	eth_put_word(0x0a, 0x0000);

	// Type de la flash, deux mots lus par 0x00AAAC et 0x00AAA2. Le firmware
	// ne s'en sert pas pour calculer la taille -- elle n'avait pas bouge
	// quand seul le type changeait -- mais il l'affiche tel quel.
	eth_put_word(0x0c, 0x0004);
	eth_put_word(0x0e, 0x225b);

	// Nom de l'application, chaine terminee par un zero. Le firmware la lit
	// depuis 0x00C6EE ; avec un premier octet nul il affichait un nom vide.
	// C'est le nom que porte l'en-tete du fichier M6V6_0.eth.
	static constexpr char appl_name[] = "Shell";
	std::copy(std::begin(appl_name), std::end(appl_name), m_eth_ram + 0x10);

	// Date de l'application, un octet par champ, lus par 0x00AB54, 0x00AB4C
	// et 0x00AB44 pour le jour, le mois et l'annee.
	m_eth_ram[0x20] = 28;
	m_eth_ram[0x21] = 2;
	m_eth_ram[0x22] = 11;

	// Version de l'application, majeure puis mineure, lues par 0x00AB8A et
	// 0x00AB82.
	m_eth_ram[0x23] = 8;
	m_eth_ram[0x24] = 10;
#endif
}


// P6 bit 2 porte la ligne de reset de la carte. Le BIOS l'abaisse, attend,
// puis la relache -- et c'est a ce moment que la vraie carte demarre son
// pSOS et finit par publier sa signature. On reinitialise donc la fenetre
// au relachement, pour que la poignee de main fonctionne aussi apres un
// reset a chaud.
void tcs6000_state::port6_w(offs_t offset, uint8_t data, uint8_t ddr)
{
	if (!BIT(ddr, 2))
		return;

	const bool reset_released = BIT(data, 2);
	if (reset_released && !m_eth_reset_state)
	{
#ifdef LOG_ETHERNET
		logerror("%s: [ethernet] reset relache, signature republiee\n", machine().describe_context());
#endif
		eth_reset_window();
	}
	m_eth_reset_state = reset_released;
}

uint8_t tcs6000_state::area_ethernet_r(offs_t offset)
{
	if (offset >= ETH_WINDOW)
	{
		log_read(area_ethernet, offset);
		return 0xff;
	}

	const uint8_t data = m_eth_ram[offset];
#ifdef LOG_ETHERNET
	if (!machine().side_effects_disabled())
		logerror("%s: [ethernet] Read 0x%02X from +0x%04X\n",
				machine().describe_context(), data, offset);
#endif
	return data;
}

void tcs6000_state::area_ethernet_w(offs_t offset, uint8_t data)
{
	if (offset >= ETH_WINDOW)
	{
		log_write(area_ethernet, offset, data);
		lcd_sniff(area_ethernet, offset, data);
		return;
	}

	// Comportement de memoire partagee : ce qui est ecrit se relit. C'est
	// ce qui fait passer le test annonce par la chaine
	// "Ethernet interface write/read test OK".
	m_eth_ram[offset] = data;
#ifdef LOG_ETHERNET
	logerror("%s: [ethernet] Write 0x%02X to +0x%04X\n",
			machine().describe_context(), data, offset);
#endif

	// Acquittement de la boite aux lettres. Le H8 ecrit le mot de commande
	// en deux acces d'un octet ; on ne reagit donc qu'a l'octet de poids
	// faible, quand le mot est complet.
	//
	// Le resultat rendu est nul, faute de savoir ce que chaque code de
	// commande est cense produire. Le journal des commandes permettra de
	// les identifier une a une, et d'affiner ce modele au coup par coup.
	if (offset == ETH_CMD + 1)
	{
		const uint16_t cmd = (uint16_t(m_eth_ram[ETH_CMD]) << 8) | m_eth_ram[ETH_CMD + 1];
		if (BIT(cmd, 15))
		{
#ifdef LOG_ETHERNET
			logerror("%s: [ethernet] commande 0x%04X acquittee\n",
					machine().describe_context(), cmd & 0x7fff);
#endif
			m_eth_ram[ETH_CMD] &= 0x7f;              // la carte efface le bit 15
			m_eth_ram[ETH_RESULT]     = 0x00;        // resultat, a affiner
			m_eth_ram[ETH_RESULT + 1] = 0x00;
		}
	}
}


// ---------------------------------------------------------------------
// Afficheur de face avant
// ---------------------------------------------------------------------

void tcs6000_state::lcd_flush()
{
	if (m_lcd_pos >= LCD_MIN_RUN)
	{
		m_lcd_line[m_lcd_pos] = '\0';
		logerror("[LCD] %s   (%s +0x%06X)\n", m_lcd_line,
				AREA_NAMES[m_lcd_area], m_lcd_start);
	}
	m_lcd_pos = 0;
}

void tcs6000_state::lcd_putchar(uint8_t data)
{
	if (data == '\r' || data == '\n' || data == 0x00)
	{
		lcd_flush();
		return;
	}
	if (data < 0x20 || data > 0x7e)
		return;

	m_lcd_line[m_lcd_pos++] = char(data);
	if (m_lcd_pos >= LCD_COLUMNS)
		lcd_flush();
}

// Point d'entree definitif, a router depuis mem_map une fois l'adresse de
// l'afficheur connue.
void tcs6000_state::lcd_w(offs_t offset, uint8_t data)
{
	lcd_putchar(data);
}

// Renifleur temporaire. Il accumule les caracteres imprimables ecrits
// dans les aires non identifiees et signale l'adresse de la premiere
// occurrence : c'est ce qui permettra de trouver ou est l'afficheur.
void tcs6000_state::lcd_sniff(area_t area, offs_t offset, uint8_t data)
{
#ifdef LOG_LCD
	// L'aire 6 est exclue : elle est modelisee en memoire partagee, et le
	// firmware y execute un test de motifs depuis 0x00A72A -- 0x55, 0x5A,
	// 0x40, tous imprimables. Ca produisait des centaines de faux positifs.
	if (area == area_ethernet)
		return;

	if (data < 0x20 || data > 0x7e)
	{
		lcd_flush();
		return;
	}

	// Un afficheur recoit ses caracteres soit toujours sur le meme port de
	// donnees, soit a des adresses consecutives. Un test memoire ecrit a
	// des adresses dispersees : exiger la continuite les elimine.
	const bool continu = (m_lcd_pos != 0) && (area == m_lcd_area)
			&& (offset == m_lcd_last || offset == m_lcd_last + 1);
	if (m_lcd_pos != 0 && !continu)
		lcd_flush();

	if (m_lcd_pos == 0)
	{
		m_lcd_area = area;
		m_lcd_start = offset;
	}
	m_lcd_last = offset;
	lcd_putchar(data);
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
	logerror("%s [Flash 29F800] write 0x%02X at 0x%04X\n", machine().describe_context(), data, offset << 1);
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
	map(0x000000, 0xffffff).rw(FUNC(tcs6000_state::catchall_r), FUNC(tcs6000_state::catchall_w));

	// area 0 : flash 28F800, 1 Mo. Ecritures journalisees et non ignorees :
	// dans une fenetre de flash, une ecriture est une commande.
	map(0x000000, 0x0fffff).rw(FUNC(tcs6000_state::flash_r), FUNC(tcs6000_state::flash_w)); 											// The actual flash
	map(0x100000, 0x1fffff).rw(FUNC(tcs6000_state::area_flash_r), FUNC(tcs6000_state::area_flash_w)); //The area should not be used

	// area 1 : SRAM sauvegardee par pile, 256 Ko
	map(0x200000, 0x23ffff).ram().share("nvram");																																	//The actual NVRAM
	map(0x240000, 0x3fffff).rw(FUNC(tcs6000_state::area_nvram_r), FUNC(tcs6000_state::area_nvram_w));	//The area should not be used

	map(0x400000, 0x5fffff).rw(FUNC(tcs6000_state::area_pcmcia_mem_r), 	FUNC(tcs6000_state::area_pcmcia_mem_w));
	map(0x600000, 0x7fffff).rw(FUNC(tcs6000_state::area_pcmcia_reg_r), 	FUNC(tcs6000_state::area_pcmcia_reg_w));
	map(0x800000, 0x9fffff).rw(FUNC(tcs6000_state::area_fpga_r), 				FUNC(tcs6000_state::area_fpga_w));

	// area 5 : le fourre-tout d'abord, puis le FDC par-dessus, afin de
	// continuer a journaliser le reste de l'area.
	map(0xa00000, 0xbfffff).rw(FUNC(tcs6000_state::area_floppy_r), FUNC(tcs6000_state::area_floppy_w));		//The area should not be used
	map(0xa00000, 0xa00007).m(m_fdc, FUNC(n82077aa_device::map));																											//The actual floppy drive

	map(0xc00000, 0xdfffff).rw(FUNC(tcs6000_state::area_ethernet_r), FUNC(tcs6000_state::area_ethernet_w));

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

	// P6 bit 2 : ligne de reset de la carte reseau. On l'observe pour
	// republier la signature 0xDEADBABE au relachement.
	m_maincpu->write_port6().set(FUNC(tcs6000_state::port6_w));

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
	m_fdc->set_ready_line_connected(false);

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