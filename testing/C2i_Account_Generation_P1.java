package C2i_other;

import java.awt.Color;
import java.awt.FileDialog;
import java.awt.Font;
import java.awt.Frame;
import java.awt.SystemColor;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Vector;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.border.EtchedBorder;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.DateUtil;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import com.ahbs.common.utililities.Utility;

import utility.FormatClass;
import utility.GlobalClass;
import utility.IBAN_generator;
import utility.MsgBox;
import java.net.InetAddress;

public class C2i_Account_Generation_P1 extends JDialog {
	private static final long serialVersionUID = 1L;
	private JPanel panel;
	private String patch_brncd = "";
	private JButton btnOk;
	private JButton btnProcess, button;
	private JButton btnNewButton;
	private String lcl_uid = "";
	private String lcl_pwd = "";

	GlobalClass gls_cls = new GlobalClass();
	private FileDialog ivjFileDialog1 = null;
	String lcl_upload_filePath = "";
	JLabel filelocation = new JLabel("fileLocation");
	private static String patchName = "C2IIMPPROCESSACC";
	private FormatClass cls_format_class = new FormatClass();
	private GlobalClass cls_globalclass = new GlobalClass();
	private String system_dateUI = null;
	private String tdate = "";
	private String cls_brn_cd = null;
	private DefaultListModel ivjdlmMsg = null;
	private FileOutputStream cls_fileobj = null;
	private FileOutputStream fileOutputStream = null;
	ArrayList<String> col_names = new ArrayList();
	String Q0;
	String Q1;
	String Q2;
	String MS;
	String Q1_STS;
	String Q2_STS;
	String Q3_STS;
	String Q4_STS;
	String folder_name = "";
	String file_name = "";
	String Conventional_Brn = "";
	String Conventional_Brn_stg = "";
	private JTextField txt_conv;
	private JTextField txt_ISL;
	private JTextField txt_HUB;
	private JButton btnReport = new JButton("Report");
	private String PATCH_EXPIRY_DATE_UI_DD_MM_YYYY = C2I_Setup_Class.patchExpiry;
	private boolean btnFlagR = false;

	C2I_Setup_Class setupClass = new C2I_Setup_Class();

	public C2i_Account_Generation_P1(String prm_conv_brn) {
		initialize();
		this.txt_conv.setText(prm_conv_brn);
		try {
			Fetch(this.gls_cls.cls_conn);
		} catch (Exception e) {
			e.printStackTrace();
		}
		try {
			Check(this.gls_cls.cls_conn);
		} catch (Exception e) {
			e.printStackTrace();
		}
		this.btnProcess.setEnabled(false);
		this.btnNewButton.setEnabled(false);
	}

	public void initialize() {
		try {
			setModal(true);
			setSize(374, 260);
			setResizable(false);
			setName("PRINT_SETUP PANEL");

			setTitle("CUSTOMER DATA IMPORT - CONVENTIONAL TO ISLAMIC");
			setLocationRelativeTo(null);
			setDefaultCloseOperation(2);
			setResizable(false);

			setContentPane(getPanel());
		} catch (Exception ex) {
			ex.printStackTrace();
		}
	}

	public static void main(String[] args) {
		C2i_Account_Generation_P1 v = new C2i_Account_Generation_P1("");
		v.setVisible(true);
	}

	private JPanel getPanel() {
		if (this.panel == null) {
			this.panel = new JPanel();
			this.panel.setBackground(SystemColor.activeCaption);
			this.panel.setBounds(20, 11, 388, 154);
			this.panel.setLayout(null);

			button = new JButton("File Browser");
			button.addActionListener(new ActionListener() {
				public void actionPerformed(ActionEvent arg0) {
					C2i_Account_Generation_P1.this.getFileDialog1().setMode(0);
					C2i_Account_Generation_P1.this.getFileDialog1().setDirectory("C://");
					C2i_Account_Generation_P1.this.getFileDialog1().setVisible(true);
					C2i_Account_Generation_P1.this.lcl_upload_filePath = (C2i_Account_Generation_P1.this
							.getFileDialog1().getDirectory()
							+ C2i_Account_Generation_P1.this.getFileDialog1().getFile());
					C2i_Account_Generation_P1.this.filelocation
							.setText(C2i_Account_Generation_P1.this.lcl_upload_filePath);
				}
			});
			this.panel.add(getBtnOk());
			button.setBounds(57, 98, 112, 23);
			this.panel.add(button);

			this.filelocation.setBounds(10, 132, 347, 14);
			this.panel.add(this.filelocation);

			JPanel panel_1 = new JPanel();
			panel_1.setBackground(SystemColor.activeCaption);
			panel_1.setBorder(new EtchedBorder(1, null, null));
			panel_1.setBounds(0, 169, 370, 52);
			this.panel.add(panel_1);
			panel_1.setLayout(null);
			panel_1.add(getbtnProcess());

			panel_1.add(getButton_1());

			this.btnReport.setEnabled(false);
			this.btnReport.addActionListener(new ActionListener() {
				public void actionPerformed(ActionEvent arg0) {
					try {
						C2i_Account_Generation_P1.this.handle_btnReport_actionPerformed(arg0);
					} catch (Exception e) {
						e.printStackTrace();
					}
				}
			});
			this.btnReport.setBounds(139, 16, 89, 25);
			panel_1.add(this.btnReport);

			JLabel label = new JLabel("Conv. Branch");
			label.setFont(new Font("Segoe UI", 0, 14));
			label.setBounds(25, 11, 86, 14);
			this.panel.add(label);

			this.txt_conv = new JTextField();
			this.txt_conv.addFocusListener(new FocusAdapter() {
				public void focusLost(FocusEvent arg0) {
					try {
						C2i_Account_Generation_P1.this.Fetch(C2i_Account_Generation_P1.this.gls_cls.cls_conn);
					} catch (Exception e) {
						e.printStackTrace();
					}
				}
			});
			this.txt_conv.setColumns(10);
			this.txt_conv.setBounds(25, 42, 91, 20);
			this.txt_conv.setDisabledTextColor(Color.black);
			this.txt_conv.setEnabled(false);
			this.panel.add(this.txt_conv);

			JLabel label_1 = new JLabel("Islamic Branch");
			label_1.setFont(new Font("Segoe UI", 0, 14));
			label_1.setBounds(140, 6, 120, 25);
			this.panel.add(label_1);

			this.txt_ISL = new JTextField();

			String textIsl = txt_ISL.getText();
			// If input is 12, String.format makes it 0012
			if (!textIsl.isEmpty() && textIsl.matches("\\d+")) {
				int valueIsl = Integer.parseInt(textIsl);
				txt_ISL.setText(String.format("%04d", valueIsl));
			}

			this.txt_ISL.setEnabled(false);
			this.txt_ISL.setColumns(10);
			this.txt_ISL.setDisabledTextColor(Color.black);
			this.txt_ISL.setBounds(150, 42, 86, 20);
			this.panel.add(this.txt_ISL);

			JLabel lblVirtualBranch = new JLabel("Virtual Branch");
			lblVirtualBranch.setFont(new Font("Segoe UI", 0, 14));
			lblVirtualBranch.setBounds(270, 6, 120, 25);
			this.panel.add(lblVirtualBranch);

			this.txt_HUB = new JTextField();
			this.txt_HUB.setEnabled(false);
			this.txt_HUB.setColumns(10);
			this.txt_HUB.setDisabledTextColor(Color.black);
			this.txt_HUB.setBounds(271, 42, 86, 20);
			this.panel.add(this.txt_HUB);
		}
		return this.panel;
	}

	private JButton getbtnProcess() {
		if (this.btnProcess == null) {
			this.btnProcess = new JButton("Process");
			this.btnProcess.setFont(new Font("Tahoma", 0, 14));
			this.btnProcess.setBounds(10, 16, 106, 23);
			this.btnProcess.setEnabled(false);
			this.btnProcess.addActionListener(new ActionListener() {
				public void actionPerformed(ActionEvent arg0) {
					C2i_Account_Generation_P1.this.handle_btnPr_actionPerformed(arg0);
				}
			});
		}
		return this.btnProcess;
	}

	private FileDialog getFileDialog1() {
		if (this.ivjFileDialog1 == null) {
			this.ivjFileDialog1 = new FileDialog(new Frame());
			this.ivjFileDialog1.setName("FileDialog1");
			this.ivjFileDialog1.setLayout(null);
		}
		return this.ivjFileDialog1;
	}

	private JButton getBtnOk() {
		if (this.btnOk == null) {
			this.btnOk = new JButton("Upload");
			this.btnOk.setBounds(220, 98, 99, 23);
			this.btnOk.setEnabled(false);
			this.btnOk.addActionListener(new ActionListener() {
				public void actionPerformed(ActionEvent arg0) {
					C2i_Account_Generation_P1.this.handle_btnOk_actionPerformed(arg0);
				}
			});
		}
		return this.btnOk;
	}

	private JButton getButton_1() {
		if (this.btnNewButton == null) {
			this.btnNewButton = new JButton("Cancel");
			this.btnNewButton.setBounds(269, 16, 89, 25);
			this.btnNewButton.addActionListener(new ActionListener() {
				public void actionPerformed(ActionEvent arg0) {
					C2i_Account_Generation_P1.this.handle_btnNewButton_actionPerformed(arg0);
				}
			});
		}
		return this.btnNewButton;
	}

	private Connection getConnection() {
		Connection lcl_conn = null;
		try {
			Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");
			try {
				PreparedStatement lcl_tempstmt = null;

				// lcl_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR", "APPUSER",
				// "APPUSER2");
				String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
				String lp_pwd_raw = "V2:<GLVWR1";
				String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
				lp_pwd = lp_pwd.substring(0, 8).toUpperCase();

				lcl_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lp_uid, lp_pwd);

				// lcl_tempstmt = lcl_conn.createStatement();

				// ResultSet lcl_rs = lcl_tempstmt.executeQuery("select user_id, password,
				// digits(brn_cd) as brn_cd from appuser.connection_tl ");

				String query = "SELECT USER_ID, PASSWORD, DIGITS(BRN_CD) AS BRN_CD FROM APPUSER.CONNECTION_TL";
				lcl_tempstmt = lcl_conn.prepareStatement(query);

				ResultSet lcl_rs = lcl_tempstmt.executeQuery();
				if (lcl_rs.next()) {
					this.lcl_uid = lcl_rs.getString("user_id");
					this.lcl_pwd = FormatClass
							.getDecryptPsw_forConn(this.lcl_uid, new String(lcl_rs.getString("password")))
							.toLowerCase();
					lcl_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR", this.lcl_uid, this.lcl_pwd);
				}

			} catch (Exception e) {
				e.printStackTrace();
			}
		} catch (Exception e) {
			e.printStackTrace();
		}
		return lcl_conn;
	}

	public void doWrite(String lcl_str, FileOutputStream flstrm) throws IOException {
		int lcl_len = lcl_str.length();
		byte[] lcl_byte = new byte[lcl_len];
		for (int i = 0; i < lcl_len; i++) {
			lcl_byte[i] = (byte) lcl_str.charAt(i);
		}
		flstrm.write(lcl_byte);
		flstrm.write(10);
	}

	public boolean imp_data(String filename) {

		FileOutputStream fout = null;
		FileOutputStream fout_details = null;
		String file_name = "";
		try {
			Vector query_vectr = new Vector();
			System.out.println("Processing --- " + filename);
			/*
			 * ResultSet lcl_rs12 = null; Statement lcl_stmt =
			 * this.gls_cls.cls_conn.createStatement(); Statement cls_stmt1 =
			 * this.gls_cls.cls_conn.createStatement(); Statement cls_stmt2 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt3 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt4 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt5 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_index =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_index2 =
			 * this.gls_cls.cls_conn.createStatement(); Statement cls_stmtChk =
			 * this.gls_cls.cls_conn.createStatement();
			 */

			StringBuffer sbCust = new StringBuffer("");
			// StringBuffer sbCustTrade = new StringBuffer("");

			// Statement st = this.gls_cls.cls_conn.createStatement();

			/*
			 * ResultSet lcl_rs1 = lcl_stmt
			 * .executeQuery("select brn_cd  from date_tl where brn_cd in (8888,1001)"); if
			 * (lcl_rs1.next()) { this.patch_brncd = lcl_rs1.getString("brn_cd"); } else {
			 * JOptionPane.showMessageDialog(null,
			 * "Patch was not executed. Connect with BOX-2 Or Box-4"); dispose(); return
			 * false; }
			 */

			String query_1 = "SELECT brn_cd FROM date_tl WHERE brn_cd IN (8888, 1001)";

			// Try-with-resources auto-closes the PreparedStatement and ResultSet in the
			// correct order
			try (PreparedStatement lcl_pstmt = gls_cls.cls_conn.prepareStatement(query_1);
					ResultSet lcl_rs1 = lcl_pstmt.executeQuery()) {

				if (lcl_rs1.next()) {
					this.patch_brncd = lcl_rs1.getString("brn_cd");
				} else {
					JOptionPane.showMessageDialog(null, "Patch was not executed. Connect with BOX-2 Or Box-4");
					dispose();
					return false;
				}

			} catch (SQLException e) {
				// Handle database connection or query execution errors cleanly
				e.printStackTrace();
				return false;
			}

			txt_conv.setText(this.cls_format_class.lPad(txt_conv.getText().trim(), 4, "0"));
			;

			/*
			 * ResultSet rs_chk_stg = cls_stmtChk.
			 * executeQuery("SELECT 1 FROM SYSCAT.TABLES WHERE TABNAME = 'C2I_BRANCH_MAP_CUST_TL_STAGING_"
			 * +txt_conv.getText().trim()+"' WITH UR ");
			 * 
			 * if(!rs_chk_stg.next()) { String StrCrStg =
			 * " CREATE TABLE DB2ADMIN.C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().
			 * trim()+" ( " + "     CONV_BRN_CD  	DECIMAL(4,0) NOT NULL,  " +
			 * "     CONV_AC_TYPE 	DECIMAL(4,0) NOT NULL,  " +
			 * "     CONV_CUST_NO 	DECIMAL(6,0) NOT NULL,  " +
			 * "     CONV_RUN_NO  	DECIMAL(2,0) NOT NULL,  " +
			 * "     CONV_CHK_DIGT	DECIMAL(1,0) NOT NULL,  " +
			 * "     CONV_IBAN    	VARCHAR(24),            " +
			 * "     OPTION       	DECIMAL(1,0) NOT NULL,  " +
			 * "     VALID        	VARCHAR(1) DEFAULT 'N', " +
			 * "     PRIMARY KEY(CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT) "
			 * + " ) " ;
			 * 
			 * lcl_stmt.executeUpdate(StrCrStg);
			 * 
			 * }
			 * 
			 * lcl_stmt.executeUpdate("DELETE FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv
			 * .getText().trim()+" ");
			 */

			// 1. Sanitize and extract the dynamic suffix from the text field
			String branchSuffix = txt_conv.getText().trim();
			String fullTableName = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + branchSuffix;

			// 2. Catalog lookup template using a ? placeholder for the table name
			String checkCatalogQuery = "SELECT 1 FROM SYSCAT.TABLES WHERE TABNAME = ? WITH UR";

			try {
				// 3. Check table existence using a PreparedStatement
				boolean tableExists = false;
				try (PreparedStatement pstmtCheck = gls_cls.cls_conn.prepareStatement(checkCatalogQuery)) {
					pstmtCheck.setString(1, fullTableName);

					try (ResultSet rs_chk_stg = pstmtCheck.executeQuery()) {
						if (rs_chk_stg.next()) {
							tableExists = true;
						}
					}
				}

				// 4. Create the staging table if it does not exist (DDL stays as static string
				// compilation)
				if (!tableExists) {
					String strCrStg = "CREATE TABLE DB2ADMIN." + fullTableName + " ( "
							+ "    CONV_BRN_CD   DECIMAL(4,0) NOT NULL,  "
							+ "    CONV_AC_TYPE  DECIMAL(4,0) NOT NULL,  "
							+ "    CONV_CUST_NO  DECIMAL(6,0) NOT NULL,  "
							+ "    CONV_RUN_NO   DECIMAL(2,0) NOT NULL,  "
							+ "    CONV_CHK_DIGT DECIMAL(1,0) NOT NULL,  "
							+ "    CONV_IBAN     VARCHAR(24),            "
							+ "    OPTION        DECIMAL(1,0) NOT NULL,  "
							+ "    VALID         VARCHAR(1) DEFAULT 'N', "
							+ "    PRIMARY KEY(CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT) " + ")";

					try (PreparedStatement pstmtCreate = gls_cls.cls_conn.prepareStatement(strCrStg)) {
						pstmtCreate.executeUpdate();
					}
				}

				// 5. Purge old records using a clean PreparedStatement
				String deleteQuery = "DELETE FROM " + fullTableName;
				try (PreparedStatement pstmtDelete = gls_cls.cls_conn.prepareStatement(deleteQuery)) {
					pstmtDelete.executeUpdate();
				}

			} catch (SQLException e) {
				e.printStackTrace();
				// Handle specific table building or clearing exceptions here
			}

			this.gls_cls.cls_conn.setAutoCommit(false);
			String cls_upload_filePath_box = filename;

			if ((filename.equals("")) || (filename.contains("null")) || (filename.contains("NULL"))) {
				new MsgBox("No File Selected.");
				return false;
			}

			int a = filename.length();
			String excel = filename.substring(a - 4, a);
			if (!excel.equalsIgnoreCase("XLSX")) {
				new MsgBox("Select XLSX File.");
				return false;
			}

			String constr = "AHABIBBR";
			String tst = cls_upload_filePath_box.replaceAll(".ixf", ".txt");
			System.out.println("Importing");

			FileInputStream inputStream = new FileInputStream(cls_upload_filePath_box);
			XSSFWorkbook workbook = new XSSFWorkbook(inputStream);
			query_vectr.removeAllElements();
			boolean isSuccess = getQuery(workbook.getSheetAt(0),
					"C2I_BRANCH_MAP_CUST_TL_STAGING_" + txt_conv.getText().trim() + "", this.gls_cls.cls_conn);

			if (!isSuccess) {
				new MsgBox("Data Insertion Failed.");
				return false;
			}
			/* ---------Customers with Trade Handling---------------- */
			/*
			 * if (!validateVisualBrn(this.gls_cls.cls_conn)) { ResultSet rs_check_option3n4
			 * = lcl_stmt3.
			 * executeQuery("SELECT DISTINCT B.CONV_BRN_CD ,B.CONV_CUST_NO FROM TFIN_IMPEX_ACC_TL A, C2I_BRANCH_MAP_CUST_TL_STAGING_"
			 * +txt_conv.getText().trim()+" B " +
			 * "WHERE A.BRN_CD = B.CONV_BRN_CD AND A.CUST_NO = B.CONV_CUST_NO AND OPTION <> 1 "
			 * ); if (rs_check_option3n4.next()) {
			 * sbCustTrade.append(this.setupClass.getCustomerWithTrade(this.gls_cls.cls_conn
			 * ,this.txt_conv.getText().toString())+ "\n"); JOptionPane .showMessageDialog(
			 * null,"Trade Customers Found against branch migrating to Virtual. Data Not Uploaded In Staging."
			 * ); dispose(); return false; } }
			 */

			/*
			 * if (!validateVisualBrn(this.gls_cls.cls_conn)) { if
			 * (this.txt_HUB.getText().equals("7777")) { ResultSet rs_check_option3n4 =
			 * lcl_stmt3 .executeQuery("select 1 from C2I_BRANCH_MAP_CUST_TL_STAGING_" +
			 * txt_conv.getText().trim() + " where conv_brn_cd =  " +
			 * this.txt_conv.getText() + " and (option in (3,4)) with ur"); if
			 * (rs_check_option3n4.next()) { JOptionPane.showMessageDialog(null,
			 * "Options Other Than (1,2) Found against dummy branch. Data Not Uploaded In Staging."
			 * ); dispose(); return false; } } }
			 */

			if (!validateVisualBrn(this.gls_cls.cls_conn)) {
				if ("7777".equals(this.txt_HUB.getText().trim())) {

					// 1. Isolate structural dynamic elements and build the parameterized SQL string
					String stagingTableName = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + this.txt_conv.getText().trim();
					String query = "SELECT 1 FROM " + stagingTableName
							+ " WHERE conv_brn_cd = ? AND option IN (3,4) WITH UR";

					// 2. Prepare, bind parameters, and safely execute the lookup
					try (PreparedStatement pstmt = this.gls_cls.cls_conn.prepareStatement(query)) {

						// Safely bind the branch filter constraint
						pstmt.setString(1, this.txt_conv.getText().trim());

						try (ResultSet rs_check_option3n4 = pstmt.executeQuery()) {
							if (rs_check_option3n4.next()) {
								JOptionPane.showMessageDialog(null,
										"Options Other Than (1,2) Found against dummy branch. Data Not Uploaded In Staging.");
								dispose();
								return false;
							}
						}
					} catch (SQLException e) {
						e.printStackTrace();
						// Handle table validation tracking failures here
					}
				}
			}

			/*
			 * ResultSet rs_check_option = lcl_stmt3
			 * .executeQuery("select 1 from C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.
			 * getText().trim()+" where conv_brn_cd =  " + this.txt_conv.getText() +
			 * " and (option not in (1,2,3,4)) with ur"); if (rs_check_option.next()) {
			 * JOptionPane .showMessageDialog(null,
			 * "Options Other Than (1,2,3,4) Found. Data Not Uploaded In Staging.");
			 * dispose(); return false; }
			 * 
			 * ResultSet rs_check_count = lcl_stmt3
			 * .executeQuery("select 1 from C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.
			 * getText().trim()+" where conv_brn_cd = " + this.txt_conv.getText() +
			 * " with ur"); if (!rs_check_count.next()) {
			 * JOptionPane.showMessageDialog(null, "Data Not Uploaded In Staging.");
			 * dispose(); return false; }
			 * 
			 * 
			 */

			String targetBranch = this.txt_conv.getText().trim();
			String stagingTableName = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + targetBranch;

			// 1. Structural templates with positional ? placeholders
			String qryInvalidOptions = "SELECT 1 FROM " + stagingTableName
					+ " WHERE conv_brn_cd = ? AND option NOT IN (1,2,3,4) WITH UR";
			String qryDataExists = "SELECT 1 FROM " + stagingTableName + " WHERE conv_brn_cd = ? WITH UR";

			try {
				// --- CHECK 1: INVALID OPTIONS VERIFICATION ---
				try (PreparedStatement pstmtOptions = this.gls_cls.cls_conn.prepareStatement(qryInvalidOptions)) {

					pstmtOptions.setString(1, targetBranch);

					try (ResultSet rs_check_option = pstmtOptions.executeQuery()) {
						if (rs_check_option.next()) {
							JOptionPane.showMessageDialog(null,
									"Options Other Than (1,2,3,4) Found. Data Not Uploaded In Staging.");
							dispose();
							return false;
						}
					}
				}

				// --- CHECK 2: DATA EXISTENCE VERIFICATION ---
				try (PreparedStatement pstmtExists = this.gls_cls.cls_conn.prepareStatement(qryDataExists)) {

					pstmtExists.setString(1, targetBranch);

					try (ResultSet rs_check_count = pstmtExists.executeQuery()) {
						if (!rs_check_count.next()) {
							JOptionPane.showMessageDialog(null, "Data Not Uploaded In Staging.");
							dispose();
							return false;
						}
					}
				}

			} catch (SQLException e) {
				e.printStackTrace();
				// Handle database error logs here
			}

			String brn_count = "0";

			/*
			 * ResultSet rs_brn_count = lcl_stmt3
			 * .executeQuery("select count(distinct(conv_brn_cd)) as brn_count from C2I_BRANCH_MAP_CUST_TL_STAGING_"
			 * +txt_conv.getText().trim()+" with ur");
			 */

			String targetBranch1 = this.txt_conv.getText().trim();
			String query = "SELECT COUNT(DISTINCT(conv_brn_cd)) AS brn_count FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"
					+ targetBranch1 + " WITH UR";

			// Try-with-resources handles automatic statement and cursor closure instantly
			// on exit
			PreparedStatement pstmtCount = this.gls_cls.cls_conn.prepareStatement(query);
			ResultSet rs_brn_count = pstmtCount.executeQuery();

			if (rs_brn_count.next()) {
				brn_count = rs_brn_count.getString("brn_count");

				if (!brn_count.equals("1")) {
					JOptionPane.showMessageDialog(null, "Multiple Branches Found In Staging, Data Not Uploaded.");
					dispose();
					return false;
				}

				// ResultSet rs_brn_validate = lcl_stmt4.executeQuery("SELECT DISTINCT
				// LEFT(DIGITS(CONV_BRN_CD),4) AS CONV_BRN_CD FROM
				// C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()+" with ur");

				String query1 = "SELECT DISTINCT LEFT(DIGITS(CONV_BRN_CD),4) AS CONV_BRN_CD FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"
						+ targetBranch + " WITH UR";

				// Try-with-resources handles automatic statement and cursor closure instantly
				// on exit
				PreparedStatement pstmtValidate = this.gls_cls.cls_conn.prepareStatement(query1);
				ResultSet rs_brn_validate = pstmtValidate.executeQuery();

				if (rs_brn_validate.next()) {
					this.Conventional_Brn_stg = rs_brn_validate.getString("CONV_BRN_CD");

					if (!this.Conventional_Brn_stg.equals(this.txt_conv.getText())) {
						JOptionPane.showMessageDialog(null,
								"Conventional Branch Mismatch In Input And File. Data Not Uploaded. \n"
										+ " Conventional_Brn_stg : " + Conventional_Brn_stg + " \n" + " File Brn_cd : "
										+ txt_conv.getText());
						dispose();
						return false;
					}

					/*
					 * String acty_p = ""; String acty_pf = ""; ResultSet rs_check_actyp = lcl_stmt3
					 * .executeQuery("SELECT DISTINCT CONV_AC_TYPE FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"
					 * +txt_conv.getText().trim()+" WHERE CONV_BRN_CD = " + this.txt_conv.getText()
					 * +
					 * " AND CONV_AC_TYPE NOT IN (SELECT DISTINCT CONV_AC_TYPE FROM C2I_ACTYP_MAP_TL WHERE CONV_BRN_CD = "
					 * + this.txt_conv.getText() + ") with ur");
					 * 
					 * if (rs_check_actyp.next()) { ResultSet rs_count_actyp = lcl_stmt5
					 * .executeQuery("SELECT DISTINCT CONV_AC_TYPE FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"
					 * +txt_conv.getText().trim()+" WHERE CONV_BRN_CD = " + this.txt_conv.getText()
					 * +
					 * " AND CONV_AC_TYPE NOT IN (SELECT DISTINCT CONV_AC_TYPE FROM C2I_ACTYP_MAP_TL WHERE CONV_BRN_CD = "
					 * + this.txt_conv.getText() + ") with ur"); while (rs_count_actyp.next()) {
					 * acty_p = rs_count_actyp.getString("CONV_AC_TYPE"); acty_pf = acty_pf + acty_p
					 * + " : "; }
					 * 
					 * JOptionPane.showMessageDialog(null,
					 * "Following Ac_Type Are Missing In Setup: " + acty_pf); lcl_stmt.
					 * executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N' WHERE patch_name = 'C2IPRODUCTADDITION'  AND conv_brn_cd = "
					 * + this.txt_conv.getText());
					 * lcl_stmt.executeUpdate("DELETE FROM C2I_ACTYP_MAP_TL_STG");
					 * lcl_stmt.executeUpdate("DELETE FROM C2I_ACTYP_MAP_TL WHERE conv_brn_cd = " +
					 * this.txt_conv.getText()); dispose(); return false; }
					 * 
					 * ResultSet rsCheckTDAcc = lcl_stmt5
					 * .executeQuery("SELECT count(1) AS TOT_ACC FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"
					 * +txt_conv.getText().trim()
					 * +" A, TERM_DEPO_AC_TL B WHERE A.CONV_BRN_CD = B.BRN_CD AND A.CONV_AC_TYPE = B.AC_TYPE AND A.CONV_CUST_NO = B.CUST_NO AND A.CONV_RUN_NO = B.RUN_NO AND A.CONV_CHK_DIGT = B.CHK_DIGT AND B.BRN_CD = "
					 * + this.txt_conv.getText().toString() + " AND A.OPTION IN (2,4) WITH UR"); if
					 * (rsCheckTDAcc.next()) { int getTotalAcc = rsCheckTDAcc.getInt("TOT_ACC"); if
					 * (getTotalAcc > 0) { String path = this.setupClass
					 * .getTermDepoAccWithClosedOpt( this.gls_cls.cls_conn,
					 * this.txt_conv.getText().toString()); JOptionPane .showMessageDialog( null,
					 * getTotalAcc +
					 * " Account(s) of Term Deposit Found with Option 2 OR 4. You can see the error in "
					 * + path); dispose(); return false; } }
					 * 
					 */

					String targetBranch2 = this.txt_conv.getText().trim();
					String stagingTableName1 = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + targetBranch2;

					// 1. Define distinct SQL statement string templates with ? placeholders
					String qryMissingAcTypes = "SELECT DISTINCT CONV_AC_TYPE FROM " + stagingTableName1
							+ " WHERE CONV_BRN_CD = ? AND CONV_AC_TYPE NOT IN (SELECT DISTINCT CONV_AC_TYPE FROM C2I_ACTYP_MAP_TL WHERE CONV_BRN_CD = ?) WITH UR";

					String qryResetSequence = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N' WHERE patch_name = 'C2IPRODUCTADDITION' AND conv_brn_cd = ?";
					String qryPurgeStgMap = "DELETE FROM C2I_ACTYP_MAP_TL_STG";
					String qryPurgeActypMap = "DELETE FROM C2I_ACTYP_MAP_TL WHERE conv_brn_cd = ?";

					String qryCheckTDAcc = "SELECT COUNT(1) AS TOT_ACC FROM " + stagingTableName1
							+ " A, TERM_DEPO_AC_TL B "
							+ "WHERE A.CONV_BRN_CD = B.BRN_CD AND A.CONV_AC_TYPE = B.AC_TYPE AND A.CONV_CUST_NO = B.CUST_NO "
							+ "AND A.CONV_RUN_NO = B.RUN_NO AND A.CONV_CHK_DIGT = B.CHK_DIGT AND B.BRN_CD = ? AND A.OPTION IN (2,4) WITH UR";

					try {
						// --- PART 1: MISSING ACCOUNT TYPE VALIDATION ---
						StringBuilder actyPfBuilder = new StringBuilder();
						boolean elementsMissing = false;

						try (PreparedStatement pstmtCheckAc = this.gls_cls.cls_conn
								.prepareStatement(qryMissingAcTypes)) {
							pstmtCheckAc.setString(1, targetBranch2);
							pstmtCheckAc.setString(2, targetBranch2);

							try (ResultSet rs_check_actyp = pstmtCheckAc.executeQuery()) {
								while (rs_check_actyp.next()) {
									elementsMissing = true;
									String acty_p = rs_check_actyp.getString("CONV_AC_TYPE");
									actyPfBuilder.append(acty_p).append(" : ");
								}
							}
						}

						// Handle structural reset and fallback state if validation fails
						if (elementsMissing) {
							JOptionPane.showMessageDialog(null,
									"Following Ac_Type Are Missing In Setup: " + actyPfBuilder.toString());

							try (PreparedStatement pstmtResetSeq = this.gls_cls.cls_conn
									.prepareStatement(qryResetSequence);
									PreparedStatement pstmtPurgeStg = this.gls_cls.cls_conn
											.prepareStatement(qryPurgeStgMap);
									PreparedStatement pstmtPurgeMap = this.gls_cls.cls_conn
											.prepareStatement(qryPurgeActypMap)) {

								pstmtResetSeq.setString(1, targetBranch);
								pstmtResetSeq.executeUpdate();

								pstmtPurgeStg.executeUpdate();

								pstmtPurgeMap.setString(1, targetBranch);
								pstmtPurgeMap.executeUpdate();
							}

							dispose();
							return false;
						}

						// --- PART 2: TERM DEPOSIT TRANSACTION OPTIONS CHECK ---
						try (PreparedStatement pstmtCheckTD = this.gls_cls.cls_conn.prepareStatement(qryCheckTDAcc)) {
							pstmtCheckTD.setString(1, targetBranch);

							try (ResultSet rsCheckTDAcc = pstmtCheckTD.executeQuery()) {
								if (rsCheckTDAcc.next()) {
									int getTotalAcc = rsCheckTDAcc.getInt("TOT_ACC");
									if (getTotalAcc > 0) {
										String path = this.setupClass.getTermDepoAccWithClosedOpt(this.gls_cls.cls_conn,
												targetBranch);
										JOptionPane.showMessageDialog(null, getTotalAcc
												+ " Account(s) of Term Deposit Found with Option 2 OR 4. You can see the error in "
												+ path);
										dispose();
										return false;
									}
								}
							}
						}

					} catch (SQLException e) {
						e.printStackTrace();
						// Handle query exceptions or execution connection drops here
					}

					try {

						/*
						 * ResultSet rs_1 =
						 * st.executeQuery("SELECT 1 FROM C2I_BRANCH_MAP_TL WHERE HUB_BRN_CD = "+
						 * this.txt_conv.getText().toString()+ " ");
						 * 
						 * if (rs_1.next()) { String valMessage =
						 * this.setupClass.preRequisiteValidation(this.gls_cls.cls_conn,
						 * this.txt_conv.getText().toString(), "", "VALNEWCSTVISUAL");
						 * 
						 * if ((!valMessage.equals("")) && (!valMessage.equals("NULL"))) { new
						 * MsgBox(valMessage); this.setupClass.changeStatus(this.txt_conv.getText(),
						 * "N", this.gls_cls.cls_conn, "C2IIMPPROCESSACC"); return false; } } else {
						 * String valMessage =
						 * this.setupClass.preRequisiteValidation(this.gls_cls.cls_conn,
						 * this.txt_conv.getText().toString(), "", "VALNEWCUST"); if
						 * ((!valMessage.equals("")) && (!valMessage.equals("NULL"))) { new
						 * MsgBox(valMessage); this.setupClass.changeStatus(this.txt_conv.getText(),
						 * "N", this.gls_cls.cls_conn, "C2IIMPPROCESSACC"); return false; } }
						 */

						String targetBranch3 = this.txt_conv.getText().toString().trim();
						String checkQuery = "SELECT 1 FROM C2I_BRANCH_MAP_TL WHERE HUB_BRN_CD = ?";

						// Try-with-resources handles automatic statement and cursor closure instantly
						// on exit
						try (PreparedStatement pstmtCheck = this.gls_cls.cls_conn.prepareStatement(checkQuery)) {

							// Bind the branch code criteria securely
							pstmtCheck.setString(1, targetBranch3);

							try (ResultSet rs_1 = pstmtCheck.executeQuery()) {
								if (rs_1.next()) {
									String valMessage = this.setupClass.preRequisiteValidation(this.gls_cls.cls_conn,
											targetBranch3, "", "VALNEWCSTVISUAL");

									// Left-aligned string content comparison checks protect against
									// NullPointerException
									if (!"".equals(valMessage) && !"NULL".equalsIgnoreCase(valMessage)) {
										new MsgBox(valMessage);
										this.setupClass.changeStatus(targetBranch3, "N", this.gls_cls.cls_conn,
												"C2IIMPPROCESSACC");
										return false;
									}
								} else {
									String valMessage = this.setupClass.preRequisiteValidation(this.gls_cls.cls_conn,
											targetBranch3, "", "VALNEWCUST");

									if (!"".equals(valMessage) && !"NULL".equalsIgnoreCase(valMessage)) {
										new MsgBox(valMessage);
										this.setupClass.changeStatus(targetBranch3, "N", this.gls_cls.cls_conn,
												"C2IIMPPROCESSACC");
										return false;
									}

									// -------------- TOD -------------- \\

									String valMessageTOD = this.setupClass.preRequisiteValidation(this.gls_cls.cls_conn,
											this.txt_conv.getText().toString(), "", "VALTOD");

									if ((!valMessageTOD.equals("")) && (!valMessageTOD.equals("NULL"))
											&& setupClass.resRequired.trim().equalsIgnoreCase("Y")) {
										new MsgBox(valMessageTOD);
										this.setupClass.changeStatus(this.txt_conv.getText(), "N",
												this.gls_cls.cls_conn, "C2IIMPPROCESSACC");
										return false;
									}

								}
							}
						} catch (SQLException e) {
							e.printStackTrace();
							// Handle specific validation or database query exceptions here
						}

						boolean chkCond = false;
						String c_chkdigt = "";

						String Acc_Cust = "Branch: " + this.txt_conv.getText() + " : Customers : ";
						String Acc_Cust_f = "";
						String Acc_f_cust = "";

						int iMulCustCount = 0;

						/*
						 * lcl_stmt.executeUpdate("UPDATE C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.
						 * getText().trim()
						 * +" SET VALID ='Y' WHERE (CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT) IN  (select CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT from C2I_BRANCH_MAP_CUST_TL_STAGING_"
						 * +txt_conv.getText().trim()
						 * +" A LEFT JOIN  (SELECT BRN_CD,AC_TYPE,CUST_NO,RUN_NO,CHK_DIGT FROM ACCOUNT_TL UNION ALL SELECT BRN_CD,AC_TYPE,CUST_NO,RUN_NO,CHK_DIGT FROM TERM_DEPO_AC_TL  UNION ALL SELECT BRN_CD,AC_TYPE,CUST_NO,RUN_NO,CHK_DIGT FROM TFIN_IMPEX_ACC_TL) B  ON A.CONV_BRN_CD=B.BRN_CD  AND A.CONV_AC_TYPE=B.AC_TYPE AND A.CONV_CUST_NO=B.CUST_NO AND A.CONV_RUN_NO=B.RUN_NO AND A.CONV_CHK_DIGT=B.CHK_DIGT  WHERE A.CONV_BRN_CD = "
						 * + this.txt_conv.getText() + " AND B.BRN_CD IS NOT NULL )");
						 * 
						 * 
						 * ResultSet rs_dup_opt = lcl_stmt3
						 * .executeQuery("SELECT COUNT(CONV_CUST_NO) AS COUNT FROM (SELECT CONV_CUST_NO "
						 * +
						 * "FROM ( SELECT CONV_BRN_CD,CONV_CUST_NO,OPTION,count(CONV_BRN_CD||CONV_CUST_NO) "
						 * + " FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()
						 * +" WHERE CONV_BRN_CD = " + this.txt_conv.getText() +
						 * " GROUP BY CONV_BRN_CD,CONV_CUST_NO,OPTION) D " + " GROUP BY CONV_BRN_CD," +
						 * "CONV_CUST_NO HAVING COUNT > 1 ) E");
						 * 
						 * if (rs_dup_opt.next()) { iMulCustCount = rs_dup_opt.getInt("COUNT");
						 * 
						 * if (iMulCustCount > 0) {
						 * 
						 * sbCust.append("" + iMulCustCount +
						 * " : Customer(s) Accounts Are Mapped With Multiple Options.\n");
						 * 
						 * chkCond = true; } }
						 */

						String branchSuffix1 = txt_conv.getText().trim();
						String targetBranch4 = this.txt_conv.getText().trim();
						String stagingTableName4 = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + branchSuffix1;

						// 1. Construct static SQL query string templates with ? parameter markers
						String updateQuery1 = "UPDATE " + stagingTableName4
								+ " SET VALID ='Y' WHERE (CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT) IN "
								+ " (SELECT CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT FROM "
								+ stagingTableName4 + " A LEFT JOIN "
								+ " (SELECT BRN_CD,AC_TYPE,CUST_NO,RUN_NO,CHK_DIGT FROM ACCOUNT_TL UNION ALL SELECT BRN_CD,AC_TYPE,CUST_NO,RUN_NO,CHK_DIGT FROM TERM_DEPO_AC_TL UNION ALL SELECT BRN_CD,AC_TYPE,CUST_NO,RUN_NO,CHK_DIGT FROM TFIN_IMPEX_ACC_TL) B "
								+ " ON A.CONV_BRN_CD=B.BRN_CD AND A.CONV_AC_TYPE=B.AC_TYPE AND A.CONV_CUST_NO=B.CUST_NO AND A.CONV_RUN_NO=B.RUN_NO AND A.CONV_CHK_DIGT=B.CHK_DIGT "
								+ " WHERE A.CONV_BRN_CD = ? AND B.BRN_CD IS NOT NULL)";

						String checkQuery1 = "SELECT COUNT(CONV_CUST_NO) AS COUNT FROM (SELECT CONV_CUST_NO "
								+ " FROM ( SELECT CONV_BRN_CD,CONV_CUST_NO,OPTION,COUNT(CONV_BRN_CD||CONV_CUST_NO) "
								+ " FROM " + stagingTableName4 + " WHERE CONV_BRN_CD = ? "
								+ " GROUP BY CONV_BRN_CD,CONV_CUST_NO,OPTION) D "
								+ " GROUP BY CONV_BRN_CD,CONV_CUST_NO HAVING COUNT(*) > 1 ) E";

						// 2. Open statements using a resource-safe try-with-resources architecture
						try (PreparedStatement pstmtUpdate = gls_cls.cls_conn.prepareStatement(updateQuery1);
								PreparedStatement pstmtCheck = gls_cls.cls_conn.prepareStatement(checkQuery1)) {

							// 3. Bind parameters and execute the database updates
							pstmtUpdate.setString(1, targetBranch4);
							pstmtUpdate.executeUpdate();

							// 4. Bind parameters and execute the data lookup validation
							pstmtCheck.setString(1, targetBranch4);
							try (ResultSet rs_dup_opt = pstmtCheck.executeQuery()) {
								if (rs_dup_opt.next()) {
									iMulCustCount = rs_dup_opt.getInt("COUNT");

									if (iMulCustCount > 0) {
										sbCust.append(iMulCustCount)
												.append(" : Customer(s) Accounts Are Mapped With Multiple Options.\n");
										chkCond = true;
									}
								}
							}
						} catch (SQLException e) {
							e.printStackTrace();
							// Handle query parsing or database transactional locks here
						}

						/*
						 * 
						 * 
						 * // ------------ DORMANT ** CND_CD: 13 ------------ // String StrDormant =
						 * " ";
						 * 
						 * StrDormant = " SELECT   " +
						 * " Count(A.CONV_CUST_NO) AS TOTAL_CUST, C.CND_CD, D.CND_DESC, A.CONV_BRN_CD    "
						 * + " FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()
						 * +" A, ACCOUNT_TL B, ACC_COND_TL C, CONDTNTL D " +
						 * " WHERE A.CONV_BRN_CD = B.BRN_CD     " +
						 * " AND A.CONV_AC_TYPE = B.AC_TYPE     " +
						 * " AND A.CONV_CUST_NO = B.CUST_NO     " +
						 * " AND A.CONV_RUN_NO = B.RUN_NO       " +
						 * " AND A.CONV_CHK_DIGT = B.CHK_DIGT   " +
						 * " AND A.CONV_BRN_CD = C.BRN_CD       " +
						 * " AND A.CONV_AC_TYPE = C.AC_TYPE     " +
						 * " AND A.CONV_CUST_NO = C.CUST_NO     " +
						 * " AND A.CONV_RUN_NO = C.RUN_NO       " +
						 * " AND A.CONV_CHK_DIGT = C.CHK_DIGT   " +
						 * " AND C.CND_CD = D.CND_CD            " +
						 * " AND C.CND_CD = 13                  " +
						 * " AND A.CONV_CUST_NO  NOT IN (       " +
						 * " SELECT                             " +
						 * "  ST.CONV_CUST_NO					 " +
						 * " FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()
						 * +" ST, ACCOUNT_TL B, ACC_COND_TL C, CONDTNTL D " +
						 * " WHERE ST.CONV_BRN_CD = B.BRN_CD        " +
						 * " AND ST.CONV_AC_TYPE = B.AC_TYPE        " +
						 * " AND ST.CONV_CUST_NO = B.CUST_NO        " +
						 * " AND ST.CONV_RUN_NO = B.RUN_NO          " +
						 * " AND ST.CONV_CHK_DIGT = B.CHK_DIGT      " +
						 * " AND ST.CONV_BRN_CD = C.BRN_CD          " +
						 * " AND ST.CONV_AC_TYPE = C.AC_TYPE        " +
						 * " AND ST.CONV_CUST_NO = C.CUST_NO        " +
						 * " AND ST.CONV_RUN_NO = C.RUN_NO          " +
						 * " AND ST.CONV_CHK_DIGT = C.CHK_DIGT      " +
						 * " AND C.CND_CD = D.CND_CD                " +
						 * " AND ST.CONV_BRN_CD   = A.CONV_BRN_CD   " +
						 * " AND ST.CONV_AC_TYPE  = A.CONV_AC_TYPE  " +
						 * " AND ST.CONV_CUST_NO  = A.CONV_CUST_NO  " +
						 * " AND ST.CONV_RUN_NO   = A.CONV_RUN_NO   " +
						 * " AND ST.CONV_CHK_DIGT = A.CONV_CHK_DIGT " +
						 * " AND C.CND_CD = 16                      " +
						 * " AND ST.OPTION = 1                      " + " AND ST.CONV_BRN_CD =  " +
						 * this.txt_conv.getText() + " " +
						 * " GROUP BY ST.CONV_BRN_CD, ST.CONV_AC_TYPE, ST.CONV_CUST_NO, ST.CONV_RUN_NO, ST.CONV_CHK_DIGT, ST.OPTION,  C.CND_CD, D.CND_DESC  "
						 * + " ORDER BY C.CND_CD ) " + " AND A.OPTION = 1    " //+
						 * " AND A.CONV_CUST_NO  <> 50008 " //+ " AND A.CONV_CUST_NO  < 900000 " +
						 * " AND A.CONV_BRN_CD =  "+ this.txt_conv.getText()+ " " +
						 * " GROUP BY C.CND_CD, D.CND_DESC, A.CONV_BRN_CD " +
						 * " HAVING Count(A.CONV_CUST_NO) > 0 ";
						 * 
						 * System.out.println("StrDormant : " + StrDormant);
						 * 
						 * ResultSet rs_Dormant = lcl_stmt3.executeQuery(StrDormant);
						 * 
						 * int iDoCustCount = 0, iDoCND_CD = 0; String StrDoCND_DESC = "";
						 * 
						 * if (rs_Dormant.next()) { iDoCustCount = rs_Dormant.getInt("TOTAL_CUST");
						 * iDoCND_CD = rs_Dormant.getInt("CND_CD"); StrDoCND_DESC =
						 * rs_Dormant.getString("CND_DESC");
						 * 
						 * if (iDoCustCount > 0) { sbCust.append("" + iDoCustCount +
						 * " : Customer(s) are Marked '" + StrDoCND_DESC + "' With Condition Code - " +
						 * iDoCND_CD + ".\n");
						 * 
						 * 
						 * chkCond = true; }
						 * 
						 * }
						 * 
						 * // ------------ DECEASED ** CND_CD: 14 ------------ //
						 * 
						 * String StrDeceased = ""; StrDeceased = " "; StrDeceased = " SELECT   " +
						 * " Count(A.CONV_CUST_NO) AS TOTAL_CUST, C.CND_CD, D.CND_DESC, A.CONV_BRN_CD    "
						 * + " FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()
						 * +" A, ACCOUNT_TL B, ACC_COND_TL C, CONDTNTL D " +
						 * " WHERE A.CONV_BRN_CD = B.BRN_CD     " +
						 * " AND A.CONV_AC_TYPE = B.AC_TYPE     " +
						 * " AND A.CONV_CUST_NO = B.CUST_NO     " +
						 * " AND A.CONV_RUN_NO = B.RUN_NO       " +
						 * " AND A.CONV_CHK_DIGT = B.CHK_DIGT   " +
						 * " AND A.CONV_BRN_CD = C.BRN_CD       " +
						 * " AND A.CONV_AC_TYPE = C.AC_TYPE     " +
						 * " AND A.CONV_CUST_NO = C.CUST_NO     " +
						 * " AND A.CONV_RUN_NO = C.RUN_NO       " +
						 * " AND A.CONV_CHK_DIGT = C.CHK_DIGT   " +
						 * " AND C.CND_CD = D.CND_CD            " +
						 * " AND C.CND_CD = 14                  " +
						 * " AND A.CONV_CUST_NO  NOT IN (       " +
						 * " SELECT                             " +
						 * "  ST.CONV_CUST_NO					 " +
						 * " FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()
						 * +" ST, ACCOUNT_TL B, ACC_COND_TL C, CONDTNTL D " +
						 * " WHERE ST.CONV_BRN_CD = B.BRN_CD        " +
						 * " AND ST.CONV_AC_TYPE = B.AC_TYPE        " +
						 * " AND ST.CONV_CUST_NO = B.CUST_NO        " +
						 * " AND ST.CONV_RUN_NO = B.RUN_NO          " +
						 * " AND ST.CONV_CHK_DIGT = B.CHK_DIGT      " +
						 * " AND ST.CONV_BRN_CD = C.BRN_CD          " +
						 * " AND ST.CONV_AC_TYPE = C.AC_TYPE        " +
						 * " AND ST.CONV_CUST_NO = C.CUST_NO        " +
						 * " AND ST.CONV_RUN_NO = C.RUN_NO          " +
						 * " AND ST.CONV_CHK_DIGT = C.CHK_DIGT      " +
						 * " AND C.CND_CD = D.CND_CD                " +
						 * " AND ST.CONV_BRN_CD   = A.CONV_BRN_CD   " +
						 * " AND ST.CONV_AC_TYPE  = A.CONV_AC_TYPE  " +
						 * " AND ST.CONV_CUST_NO  = A.CONV_CUST_NO  " +
						 * " AND ST.CONV_RUN_NO   = A.CONV_RUN_NO   " +
						 * " AND ST.CONV_CHK_DIGT = A.CONV_CHK_DIGT " +
						 * " AND C.CND_CD = 16                      " +
						 * " AND ST.OPTION = 1                      " + " AND ST.CONV_BRN_CD =  " +
						 * this.txt_conv.getText() + " " +
						 * " GROUP BY ST.CONV_BRN_CD, ST.CONV_AC_TYPE, ST.CONV_CUST_NO, ST.CONV_RUN_NO, ST.CONV_CHK_DIGT, ST.OPTION,  C.CND_CD, D.CND_DESC  "
						 * + " ORDER BY C.CND_CD ) " + " AND A.OPTION = 1    " //+
						 * " AND A.CONV_CUST_NO  <> 50008 " //+ " AND A.CONV_CUST_NO  < 900000 " +
						 * " AND A.CONV_BRN_CD =  " + this.txt_conv.getText() + " " +
						 * " GROUP BY C.CND_CD, D.CND_DESC, A.CONV_BRN_CD " +
						 * " HAVING Count(A.CONV_CUST_NO) > 0 ";
						 * 
						 * System.out.println("StrDeceased : " + StrDeceased);
						 * 
						 * ResultSet rs_Deceased = lcl_stmt3 .executeQuery(StrDeceased);
						 * 
						 * int iDeCustCount = 0; int iDeCND_CD = 0; String StrDeCND_DESC = "";
						 * 
						 * if (rs_Deceased.next()) { iDeCustCount = rs_Deceased.getInt("TOTAL_CUST");
						 * iDeCND_CD = rs_Deceased.getInt("CND_CD"); StrDeCND_DESC =
						 * rs_Deceased.getString("CND_DESC");
						 * 
						 * if (iDeCustCount > 0) { sbCust.append("" + iDeCustCount +
						 * " : Customer(s) are Marked '" + StrDeCND_DESC + "' With Condition Code - " +
						 * iDeCND_CD + ".\n");
						 * 
						 * 
						 * chkCond = true; } }
						 * 
						 */
						// ------------ TOD ACCRUAL ------------ //

						int iTodCustCount = 0;
						/*
						 * String StrTOD = ""; StrTOD = " SELECT COUNT(CONV_CUST_NO) AS TOTAL_CUST  " +
						 * " FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()
						 * +" A, ACCOUNT_TL B " + " WHERE A.CONV_BRN_CD = B.BRN_CD    " +
						 * " AND A.CONV_AC_TYPE = B.AC_TYPE    " + " AND A.CONV_CUST_NO = B.CUST_NO    "
						 * + " AND A.CONV_RUN_NO = B.RUN_NO      " +
						 * " AND A.CONV_CHK_DIGT = B.CHK_DIGT  " + " AND A.CONV_BRN_CD = " +
						 * this.txt_conv.getText() + " " + " AND B.LEDG_BAL < 0                " +
						 * " AND B.IN_ACR_D < 0                " + " AND B.LIM_AMT = 0                 "
						 * + " AND A.OPTION = 1                   " +
						 * " GROUP BY A.CONV_BRN_CD, A.CONV_AC_TYPE, A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, A.OPTION "
						 * + " HAVING Count( A.CONV_CUST_NO ) > 0 ";
						 * 
						 * System.out.println("StrTOD : " + StrTOD);
						 * 
						 * ResultSet rs_TOD = lcl_stmt3.executeQuery(StrTOD);
						 * 
						 * 
						 * 
						 * if (rs_TOD.next()) { iTodCustCount = rs_TOD.getInt("TOTAL_CUST");
						 * 
						 * if (iTodCustCount > 0) { sbCust.append("" + iTodCustCount +
						 * " : Customer(s) are Found With TOD ACCRUAL.\n"); chkCond = true; } }
						 */

						String branchSuffix2 = txt_conv.getText().trim();
						String targetBranch5 = this.txt_conv.getText().trim();
						String stagingTableName2 = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + branchSuffix2;

						/*
						 * String strTOD = "SELECT COUNT(CONV_CUST_NO) AS TOTAL_CUST " + "FROM " +
						 * stagingTableName2 + " A, ACCOUNT_TL B " + "WHERE A.CONV_BRN_CD = B.BRN_CD " +
						 * "AND A.CONV_AC_TYPE = B.AC_TYPE " + "AND A.CONV_CUST_NO = B.CUST_NO " +
						 * "AND A.CONV_RUN_NO = B.RUN_NO " + "AND A.CONV_CHK_DIGT = B.CHK_DIGT " +
						 * "AND A.CONV_BRN_CD = ? " // Parameter placeholder + "AND B.LEDG_BAL < 0 " +
						 * "AND B.IN_ACR_D < 0 " + "AND B.LIM_AMT = 0 " + "AND A.OPTION = 1 " +
						 * "GROUP BY A.CONV_BRN_CD, A.CONV_AC_TYPE, A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, A.OPTION "
						 * + "HAVING COUNT(A.CONV_CUST_NO) > 0";
						 * 
						 * System.out.println("Executing parameterized TOD query on: " +
						 * stagingTableName2);
						 * 
						 * // Use try-with-resources to manage statement and result set lifecycles
						 * automatically try (PreparedStatement pstmtTOD =
						 * gls_cls.cls_conn.prepareStatement(strTOD)) {
						 * 
						 * // Bind the branch filter parameter securely pstmtTOD.setString(1,
						 * targetBranch5);
						 * 
						 * try (ResultSet rs_TOD = pstmtTOD.executeQuery()) {
						 * 
						 * if (rs_TOD.next()) { iTodCustCount = rs_TOD.getInt("TOTAL_CUST");
						 * 
						 * if (iTodCustCount > 0) { sbCust.append(iTodCustCount)
						 * .append(" : Customer(s) are Found With TOD ACCRUAL.\n"); chkCond = true; //
						 * Assumes variable is defined outside this snippet scope } } } } catch
						 * (SQLException e) { e.printStackTrace(); // Handle database connectivity or
						 * query processing faults here }
						 */

						/*
						 * if (iDoCustCount > 0 || iDeCustCount > 0 || iTodCustCount > 0) { //String
						 * path = this.setupClass.getCustomerWithDormant (this.gls_cls.cls_conn,
						 * this.txt_conv.getText().toString()); JOptionPane.showMessageDialog(null,
						 * iDoCustCount + " : Customer(s) are Marked '"
						 * +StrDoCND_DESC+"' With Condition Code '" +iDoCND_CD+"'." + "\n" +
						 * iDeCustCount + " : Customer(s) are Marked '"
						 * +StrDeCND_DESC+"' With Condition Code '" +iDeCND_CD+"'." + "\n" +
						 * iTodCustCount + " : Customer(s) are Found With TOD ACCRUAL." + "\n" +
						 * "NOTE: All these Customers Should Be Migrated To Virtual (Option : 3).\n You can see the error in Report: "
						 * //+ path ); dispose(); return false; }
						 */

						/*
						 * if (chkCond == true) { String path1 = "", path2 = "", path3;
						 * 
						 * StringBuffer sb = new StringBuffer(""); if (iMulCustCount > 0) {
						 * sb.append(this.setupClass.getCustomerWithMultipleOpt(this.gls_cls.cls_conn,
						 * this.txt_conv.getText().toString()) + "\n"); }
						 * 
						 * if (iTodCustCount > 0) {
						 * sb.append(this.setupClass.getCustomerWithTOD(this.gls_cls.cls_conn,
						 * this.txt_conv.getText().toString()) + "\n");
						 * sbCust.append("\n TOD Accounts Should be Marked With Option: 3."); }
						 * 
						 * JOptionPane.showMessageDialog(null, sbCust.append("") +
						 * "\n\n You can see the error in Report: \n\n" + sb.append(" ")); return false;
						 * }
						 */

						if (chkCond) { // Simplified boolean comparison evaluation
							String path1 = "", path2 = "", path3; // Retained original variable declarations from
																	// context

							// StringBuilder is faster and more efficient than legacy StringBuffer in
							// single-threaded environments
							StringBuilder sb = new StringBuilder();
							String targetBranch6 = this.txt_conv.getText().toString().trim();

							if (iMulCustCount > 0) {
								sb.append(this.setupClass.getCustomerWithMultipleOpt(this.gls_cls.cls_conn,
										targetBranch6)).append("\n");
							}

							/*
							 * if (iTodCustCount > 0) {
							 * sb.append(this.setupClass.getCustomerWithTOD(this.gls_cls.cls_conn,
							 * targetBranch6)) .append("\n");
							 * sbCust.append("\n TOD Accounts Should be Marked With Option: 3."); }
							 */

							// Combined message payload cleanly without generating garbage empty literal
							// string objects ("")
							String dialogMessage = sbCust.toString() + "\n\n You can see the error in Report: \n\n"
									+ sb.toString() + " ";

							JOptionPane.showMessageDialog(null, dialogMessage);
							return false;
						}

						// --------------------- //

						/*
						 * ResultSet rs_acc_valid = lcl_stmt3
						 * .executeQuery("select 1 from C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.
						 * getText().trim()+" where conv_brn_cd = " + this.txt_conv.getText() +
						 * " AND VALID = 'N' with ur"); if (rs_acc_valid.next()) {
						 * JOptionPane.showMessageDialog(null,
						 * "Staging Data Mismatch With Actual Accounts. Data Not Uploaded..");
						 * dispose(); return false; }
						 */

						String targetBranch7 = this.txt_conv.getText().trim();
						String query3 = "SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL_STAGING_" + targetBranch7
								+ " WHERE conv_brn_cd = ? AND VALID = 'N' WITH UR";

						// Try-with-resources handles automatic statement and cursor closure instantly
						// on block exit
						try (PreparedStatement pstmtValid = this.gls_cls.cls_conn.prepareStatement(query3)) {

							// Bind the branch code filter parameter securely
							pstmtValid.setString(1, targetBranch7);

							try (ResultSet rs_acc_valid = pstmtValid.executeQuery()) {
								if (rs_acc_valid.next()) {
									JOptionPane.showMessageDialog(null,
											"Staging Data Mismatch With Actual Accounts. Data Not Uploaded..");
									dispose();
									return false;
								}
							}
						} catch (SQLException e) {
							e.printStackTrace();
							// Handle specific staging table structure or database reading errors here
						}

						/*
						 * String StrInsCust = "";
						 * 
						 * StrInsCust =
						 * "INSERT INTO C2I_BRANCH_MAP_CUST_TL SELECT CONV_BRN_CD,CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,"
						 * +
						 * "CONV_CHK_DIGT,CONV_IBAN,OPTION,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,'N' "
						 * + " ,(select migration_date from C2I_BRANCH_MAP_TL WHERE conv_brn_cd = " +
						 * this.txt_conv.getText() + ") " +
						 * "FROM C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()+" A " +
						 * 
						 * 
						 * " WHERE A.conv_brn_cd = "+ this.txt_conv.getText() + " " +
						 * " AND NOT EXISTS (SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL B " +
						 * " WHERE A.CONV_BRN_CD = B.CONV_BRN_CD   " +
						 * " AND A.CONV_AC_TYPE = B.CONV_AC_TYPE   " +
						 * " AND A.CONV_CUST_NO = B.CONV_CUST_NO   " +
						 * " AND A.CONV_RUN_NO = B.CONV_RUN_NO     " +
						 * " AND A.CONV_CHK_DIGT = B.CONV_CHK_DIGT " + // " AND B.C2I_STATUS = 'N' " +
						 * " AND A.CONV_BRN_CD = "+ this.txt_conv.getText() + ") " +
						 * 
						 * " ";
						 * 
						 * 
						 * System.out.println("StrInsCust : "+ StrInsCust);
						 * 
						 * lcl_stmt.executeUpdate(StrInsCust);
						 * 
						 */

						String targetBranch8 = this.txt_conv.getText().trim();
						String stagingTableName7 = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + targetBranch8;

						// 1. Construct the structural query template with ? parameter placeholders
						String strInsCust = "INSERT INTO C2I_BRANCH_MAP_CUST_TL "
								+ "SELECT CONV_BRN_CD, CONV_AC_TYPE, CONV_CUST_NO, CONV_RUN_NO, CONV_CHK_DIGT, CONV_IBAN, OPTION, "
								+ "NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'N', "
								+ "(SELECT migration_date FROM C2I_BRANCH_MAP_TL WHERE conv_brn_cd = ?) " // Parameter 1
								+ "FROM " + stagingTableName7 + " A " + "WHERE A.conv_brn_cd = ? " // Parameter 2
								+ "AND NOT EXISTS (SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL B "
								+ "WHERE A.CONV_BRN_CD = B.CONV_BRN_CD " + "AND A.CONV_AC_TYPE = B.CONV_AC_TYPE "
								+ "AND A.CONV_CUST_NO = B.CONV_CUST_NO " + "AND A.CONV_RUN_NO = B.CONV_RUN_NO "
								+ "AND A.CONV_CHK_DIGT = B.CONV_CHK_DIGT " + "AND A.CONV_BRN_CD = ?)"; // Parameter 3

						System.out.println(
								"Executing parameterized batch customer record migration into C2I_BRANCH_MAP_CUST_TL");

						// 2. Open statement inside try-with-resources to automatically close server
						// handles on finish
						try (PreparedStatement pstmtInsCust = gls_cls.cls_conn.prepareStatement(strInsCust)) {

							// 3. Bind the same branch code variable to all 3 parameters in sequential order
							pstmtInsCust.setString(1, targetBranch8);
							pstmtInsCust.setString(2, targetBranch8);
							pstmtInsCust.setString(3, targetBranch8);

							// 4. Run database updates safely
							pstmtInsCust.executeUpdate();

						} catch (SQLException e) {
							e.printStackTrace();
							return false;
							// Handle index constraints, duplicate key errors, or connectivity drops here
						}

						// ------** Commented as it is now catered in Portal **------//

						/*
						 * lcl_stmt.
						 * executeUpdate("UPDATE C2I_BRANCH_MAP_CUST_TL SET OPTION = 1 where CONV_BRN_CD = "
						 * + this.txt_conv.getText() +
						 * " AND C2I_STATUS = 'N' AND (CONV_CUST_NO =50008 or CONV_CUST_NO > 900000)");
						 */

					} catch (Exception ex) {
						ex.printStackTrace();

						// lcl_stmt.executeUpdate("UPDATE
						// C2I_BRANCH_MAP_CUST_TL_STAGING_"+txt_conv.getText().trim()+" SET VALID = 'N'
						// WHERE conv_brn_cd = "+ this.txt_conv.getText());

						String targetBranch9 = this.txt_conv.getText().trim();
						String stagingTableName9 = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + targetBranch9;
						String updateQuery = "UPDATE " + stagingTableName9 + " SET VALID = 'N' WHERE conv_brn_cd = ?";

						System.out.println("Executing parameterized validation reset on table: " + stagingTableName9);

						// Try-with-resources handles automatic statement closure instantly on finish or
						// error
						try (PreparedStatement pstmtReset = gls_cls.cls_conn.prepareStatement(updateQuery)) {

							// Bind the branch filter parameter securely
							pstmtReset.setString(1, targetBranch9);

							// Execute the database update
							pstmtReset.executeUpdate();

						} catch (SQLException e) {
							e.printStackTrace();
							// Handle database connectivity or query processing faults here
						}

					}

				}

			}

			this.gls_cls.cls_conn.setAutoCommit(true);
		} catch (Exception e) {
			e.printStackTrace();
			System.out.print("Error while importing data" + e);
			return false;
		}

		return true;
	}

	public boolean Process(String filename) {
		FileOutputStream fout = null;
		FileOutputStream fout_details = null;

		String file_name = "";
		String folder_name = "";
		try {
			this.gls_cls.cls_conn.setAutoCommit(false);

			Vector query_vectr = new Vector();
			System.out.println("Processing --- " + filename);
			/*
			 * ResultSet lcl_rs12 = null; Statement lcl_stmt =
			 * this.gls_cls.cls_conn.createStatement(); Statement cls_upd =
			 * this.gls_cls.cls_conn.createStatement(); Statement cls_stmt2 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt3 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt4 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt5 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt6 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt7 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_ibanset =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_ibanset2 =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_ibanget =
			 * this.gls_cls.cls_conn.createStatement(); Statement lcl_stmt_serv =
			 * this.gls_cls.cls_conn.createStatement();
			 */
			this.Conventional_Brn = this.txt_conv.getText();

			folder_name = Exception(this.Conventional_Brn);
			file_name = folder_name + patchName + "_" + this.Conventional_Brn + ".wri";

			if (this.Conventional_Brn.isEmpty()) {
				JOptionPane.showMessageDialog(null, "INSERT BRANCH CODE");
			}

			if (!validateVisualBrn(this.gls_cls.cls_conn)) {
				if (!validate(this.gls_cls.cls_conn)) {
					JOptionPane.showMessageDialog(null, "Branch Not Found In Conversion Setup");
				} else {

					// ResultSet rs_check_patch = lcl_stmt3.executeQuery("select 1 from
					// C2I_BRANCH_MAP_SEQUENCE_TL where patch_name = '"+ patchName+ "' and status =
					// 'N' AND conv_brn_cd = "+ this.Conventional_Brn);

					String query = "SELECT 1 FROM C2I_BRANCH_MAP_SEQUENCE_TL WHERE patch_name = ? AND status = 'N' AND conv_brn_cd = ?";

					// Use try-with-resources to manage the PreparedStatement lifecycle
					// automatically
					PreparedStatement pstmtCheckPatch = gls_cls.cls_conn.prepareStatement(query);

					// Bind all parameters sequentially in their exact order of appearance
					pstmtCheckPatch.setString(1, patchName);
					pstmtCheckPatch.setString(2, this.Conventional_Brn); // Change to setInt if your branch variable is
																			// numeric

					ResultSet rs_check_patch = pstmtCheckPatch.executeQuery();

					if (!rs_check_patch.next()) {
						JOptionPane.showMessageDialog(null, "Patch Not Found/Status Not 'N' In Sequence Table");
					} else {

						/*
						 * lcl_stmt.
						 * executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N' WHERE patch_name = '"
						 * + patchName + "' AND conv_brn_cd = " + this.Conventional_Brn);
						 */

						// Use try-with-resources to manage the PreparedStatement lifecycle
						// automatically
						try (PreparedStatement pstmt = gls_cls.cls_conn.prepareStatement(
								"UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N' WHERE patch_name = ? AND conv_brn_cd = ?")) {

							// Bind parameters sequentially in their exact order of appearance
							pstmt.setString(1, patchName);
							pstmt.setString(2, this.Conventional_Brn); // Change to setInt if your branch variable is a
																		// numeric primitive type

							// Execute the database update
							pstmt.executeUpdate();

						} catch (SQLException e) {
							e.printStackTrace();
							// Handle specific database connectivity or modification exceptions here
						}

						file_name = folder_name + "C2IIMPPROCESSACC_" + this.Conventional_Brn + ".wri";
						int CONV_BRN = 0;
						int CONV_AC_TYPE = 0;
						int CONV_CUST_NO = 0;
						int CONV_RUN_NO = 0;
						int CONV_CHK_DIGT = 0;
						int ISL_BRN_CD = 0;
						int HUB_BRN_CD = 0;

						String SRCTABLENAME = "";
						String TRGTABLENAME = "";
						String SRC_DBNAME = "";
						String TRG_DBNAME = "";
						String TABLE_SEQ = "";
						String Q1_DATA_INSERT_STG = "";
						String Q2_DATA_UPD_STG = "";
						String Q3_DATA_INSERT_TRG = "";
						String Q4_DATA_UPD_TRG = "";
						String ISACTIVE = "";
						String STAGING_FLG = "";

						/*
						 * ResultSet lcl_rs2 = lcl_stmt3.
						 * executeQuery("select ISL_BRN_CD ,HUB_BRN_CD from C2I_BRANCH_MAP_TL where conv_brn_cd = "
						 * + this.Conventional_Brn);
						 * 
						 * if (lcl_rs2.next()) { ISL_BRN_CD = lcl_rs2.getInt("ISL_BRN_CD"); HUB_BRN_CD =
						 * lcl_rs2.getInt("HUB_BRN_CD"); }
						 * 
						 * 
						 * if (ISL_BRN_CD != 0) { this.MS =
						 * "1.Islamic Account Number Creation - Started";
						 * 
						 * cls_stmt2
						 * .executeUpdate("MERGE INTO C2I_BRANCH_MAP_CUST_TL X  USING (SELECT * FROM C2I_BRANCH_MAP_CUST_TL WHERE OPTION = 1 AND C2I_STATUS = 'N' AND CONV_BRN_CD = "
						 * + this.Conventional_Brn + " ) a " +
						 * " ON ( A.CONV_BRN_CD=X.CONV_BRN_CD AND a.CONV_AC_TYPE=x.CONV_AC_TYPE AND a.CONV_cust_no=x.CONV_cust_no  AND  A.CONV_run_no=X.CONV_run_no AND a.CONV_CHK_DIGT=x.CONV_CHK_DIGT AND value(A.CONV_IBAN,'0')=value(x.CONV_IBAN,'0') AND X.OPTION in (1) AND X.CONV_BRN_CD = "
						 * + this.Conventional_Brn + ")  " + " WHEN MATCHED THEN " +
						 * " UPDATE SET (X.ISl_BRN_cd, X.isl_AC_TYPE, X.isl_CUST_NO, X.isl_RUN_NO, X.ISL_CHK_DIGT, X.ISL_IBAN) = ("
						 * + this.Conventional_Brn +
						 * ",a.CONV_AC_TYPE,x.CONV_cust_no , x.CONV_run_no,x.CONV_CHK_DIGT,x.CONV_IBAN) "
						 * ); }
						 */

						String selectQuery = "SELECT ISL_BRN_CD, HUB_BRN_CD FROM C2I_BRANCH_MAP_TL WHERE conv_brn_cd = ?";

						String mergeQuery = "MERGE INTO C2I_BRANCH_MAP_CUST_TL X "
								+ "USING (SELECT * FROM C2I_BRANCH_MAP_CUST_TL WHERE OPTION = 1 AND C2I_STATUS = 'N' AND CONV_BRN_CD = ?) a " // Parameter
																																				// 1
								+ "ON (A.CONV_BRN_CD = X.CONV_BRN_CD AND a.CONV_AC_TYPE = x.CONV_AC_TYPE AND a.CONV_cust_no = x.CONV_cust_no "
								+ "AND A.CONV_run_no = X.CONV_run_no AND a.CONV_CHK_DIGT = x.CONV_CHK_DIGT AND VALUE(A.CONV_IBAN,'0') = VALUE(x.CONV_IBAN,'0') "
								+ "AND X.OPTION IN (1) AND X.CONV_BRN_CD = ?) " // Parameter 2
								+ "WHEN MATCHED THEN "
								+ "UPDATE SET (X.ISl_BRN_cd, X.isl_AC_TYPE, X.isl_CUST_NO, X.isl_RUN_NO, X.ISL_CHK_DIGT, X.ISL_IBAN) = "
								+ "(?, a.CONV_AC_TYPE, x.CONV_cust_no, x.CONV_run_no, x.CONV_CHK_DIGT, x.CONV_IBAN)"; // Parameter
																														// 3
																														// (using
																														// your
																														// branch
																														// variable)

						System.out.println("Executing parameterized account selection and merge mapping routines.");

						// Use try-with-resources to manage your PreparedStatements lifecycle
						// automatically
						try (PreparedStatement pstmtSelect = gls_cls.cls_conn.prepareStatement(selectQuery);
								PreparedStatement pstmtMerge = gls_cls.cls_conn.prepareStatement(mergeQuery)) {

							// 1. Bind and execute the branch metadata lookup
							pstmtSelect.setString(1, this.Conventional_Brn);

							try (ResultSet lcl_rs2 = pstmtSelect.executeQuery()) {
								if (lcl_rs2.next()) {
									ISL_BRN_CD = lcl_rs2.getInt("ISL_BRN_CD");
									HUB_BRN_CD = lcl_rs2.getInt("HUB_BRN_CD");
								}
							}

							// 2. Conditional processing path based on selection output metrics
							if (ISL_BRN_CD != 0) {
								this.MS = "1.Islamic Account Number Creation - Started";

								// Bind all 3 inputs sequentially in their exact order of appearance in the
								// merge template
								pstmtMerge.setString(1, this.Conventional_Brn);
								pstmtMerge.setString(2, this.Conventional_Brn);
								pstmtMerge.setString(3, this.Conventional_Brn); // Injecting Conventional_Brn as the new
																				// X.ISl_BRN_cd value

								pstmtMerge.executeUpdate();
							}
						} catch (SQLException e) {
							e.printStackTrace();
							// Handle specific transaction conflicts or lock timeouts here
						}

						String Criteria = "";

						/*
						 * if (HUB_BRN_CD == 1001) { SRC_DBNAME = "BOX4"; String SRV_NAME = "";
						 * ResultSet rs_server3 = lcl_stmt_serv.executeQuery(
						 * "select servername from SYSCAT.servers where ucase(servername) like ucase('%"
						 * + SRC_DBNAME + "%')"); if (rs_server3.next()) SRV_NAME =
						 * rs_server3.getString("servername"); Criteria = SRV_NAME + ".DB2ADMIN."; }
						 */

						if (HUB_BRN_CD == 1001) {
							String srcDbName = "BOX4";
							String srvName = "";

							// Try-with-resources handles automatic statement and cursor closure
							try (PreparedStatement pstmtServer = gls_cls.cls_conn.prepareStatement(
									"SELECT servername FROM syscat.servers WHERE UCASE(servername) LIKE UCASE(?)")) {

								// Pass the wildcards directly inside the parameter string mapping
								pstmtServer.setString(1, "%" + srcDbName + "%");

								try (ResultSet rs_server3 = pstmtServer.executeQuery()) {
									if (rs_server3.next()) {
										srvName = rs_server3.getString("servername");
									}
								}

								if (!srvName.isEmpty()) {
									Criteria = srvName.trim() + ".DB2ADMIN.";
								}

							} catch (SQLException e) {
								e.printStackTrace();
								// Handle database exception logic here
							}
						}

						if (HUB_BRN_CD != 0) {

							/*
							 * int custno_ctrl_no = 0;
							 * 
							 * cls_stmt2
							 * .executeUpdate("MERGE INTO C2I_BRANCH_MAP_CUST_TL X USING (select * from C2I_BRANCH_MAP_CUST_TL) a ON ( A.CONV_BRN_CD=X.CONV_BRN_CD AND a.CONV_AC_TYPE=x.CONV_AC_TYPE AND a.CONV_cust_no=x.CONV_cust_no  AND  A.CONV_run_no=X.CONV_run_no AND a.CONV_CHK_DIGT=x.CONV_CHK_DIGT AND value(A.CONV_IBAN,'0')=value(x.CONV_IBAN,'0') AND X.OPTION in (3) AND X.CONV_BRN_CD = "
							 * + this.Conventional_Brn +
							 * ")  WHEN MATCHED THEN UPDATE SET (X.HUB_BRN_cd,X.HUB_AC_TYPE,X.HUB_CUST_NO,X.HUB_RUN_NO,X.HUB_CHK_DIGT,X.HUB_IBAN) = ("
							 * + this.Conventional_Brn +
							 * ",a.CONV_AC_TYPE,x.CONV_cust_no , x.CONV_run_no,x.CONV_CHK_DIGT,x.CONV_IBAN) "
							 * ); cls_stmt2
							 * .executeUpdate("update C2I_BRANCH_MAP_CUST_TL  set hub_brn_cd = " +
							 * this.txt_HUB.getText() + " where CONV_BRN_CD=" + this.Conventional_Brn +
							 * " and OPTION in (3)");
							 * 
							 * cls_stmt2
							 * .executeUpdate("UPDATE C2I_BRANCH_MAP_CUST_TL SET ISL_CHK_DIGT = right(((substr((lpad(ISL_BRN_CD , 4, 0)),1,1) * 1)  + (substr((lpad(ISL_BRN_CD , 4, 0)),2,1) * 2)  + (substr((lpad(ISL_BRN_CD , 4, 0)),3,1) * 1)  + (substr((lpad(ISL_BRN_CD , 4, 0)),4,1) * 2)  + (substr((lpad(ISL_AC_TYPE , 4, 0)),1,1) * 3)  + (substr((lpad(ISL_AC_TYPE , 4, 0)),2,1) * 1) + (substr((lpad(ISL_AC_TYPE , 4, 0)),3,1) * 2)  + (substr((lpad(ISL_AC_TYPE , 4, 0)),4,1) * 1)  + (substr((lpad(ISL_CUST_NO , 6, 0)),1,1) * 2)  + (substr((lpad(ISL_CUST_NO , 6, 0)),2,1) * 1)  + (substr((lpad(ISL_CUST_NO , 6, 0)),3,1) * 2)  + (substr((lpad(ISL_CUST_NO , 6, 0)),4,1) * 1)  + (substr((lpad(ISL_CUST_NO , 6, 0)),5,1) * 2)  + (substr((lpad(ISL_CUST_NO , 6, 0)),6,1) * 1) + (substr((lpad(ISL_RUN_NO , 2, 0)),1,1) * 2) + (substr((lpad(ISL_RUN_NO , 2, 0)),2,1) * 1)) ,1) where OPTION IN (1,2) AND CONV_BRN_CD = "
							 * + this.Conventional_Brn);
							 * 
							 * cls_stmt2
							 * .executeUpdate("UPDATE C2I_BRANCH_MAP_CUST_TL SET HUB_CHK_DIGT = right(((substr((lpad(HUB_BRN_CD , 4, 0)),1,1) * 1) + (substr((lpad(HUB_BRN_CD , 4, 0)),2,1) * 2) + (substr((lpad(HUB_BRN_CD , 4, 0)),3,1) * 1) + (substr((lpad(HUB_BRN_CD , 4, 0)),4,1) * 2)  + (substr((lpad(HUB_AC_TYPE , 4, 0)),1,1) * 3)  + (substr((lpad(HUB_AC_TYPE , 4, 0)),2,1) * 1)  + (substr((lpad(HUB_AC_TYPE , 4, 0)),3,1) * 2)  + (substr((lpad(HUB_AC_TYPE , 4, 0)),4,1) * 1)  + (substr((lpad(HUB_CUST_NO , 6, 0)),1,1) * 2)  + (substr((lpad(HUB_CUST_NO , 6, 0)),2,1) * 1)  + (substr((lpad(HUB_CUST_NO , 6, 0)),3,1) * 2)  + (substr((lpad(HUB_CUST_NO , 6, 0)),4,1) * 1)  + (substr((lpad(HUB_CUST_NO , 6, 0)),5,1) * 2)  + (substr((lpad(HUB_CUST_NO , 6, 0)),6,1) * 1)  + (substr((lpad(HUB_RUN_NO , 2, 0)),1,1) * 2)   + (substr((lpad(HUB_RUN_NO , 2, 0)),2,1) * 1)) ,1) where OPTION IN (3,4) AND CONV_BRN_CD = "
							 * + this.Conventional_Brn);
							 * 
							 * IBAN_generator iban2 = new IBAN_generator();
							 * 
							 * String lcl_brncd = ""; String brn_cd = ""; String ac_type = ""; String
							 * SERVER_NAME = ""; String cust_no = ""; String run_no = ""; String chk_digt =
							 * ""; String COUNTRYCODE = ""; String IBAN_brncd = ""; String account = "";
							 * String iban_no = ""; String iban_acc = ""; lcl_brncd = this.Conventional_Brn;
							 * brn_cd = ""; ac_type = ""; cust_no = ""; run_no = ""; chk_digt = "";
							 * COUNTRYCODE = ""; IBAN_brncd = ""; account = ""; iban_no = ""; iban_acc = "";
							 * SERVER_NAME = "";
							 * 
							 * ResultSet BRN_IDENT2 = lcl_stmt7
							 * .executeQuery("select HUB_BRN_CD from C2I_BRANCH_MAP_CUST_TL where C2I_STATUS = 'N' AND CONV_BRN_CD =  "
							 * + this.Conventional_Brn + "  and HUB_BRN_CD is not null with ur"); if
							 * (BRN_IDENT2.next()) { lcl_brncd = BRN_IDENT2.getString("HUB_BRN_CD"); }
							 * 
							 * String StrIBAN = ""; StrIBAN = "select country_cd,IBAN_brncd from " +
							 * Criteria + "iban_setup_tl where brn_cd = " + lcl_brncd;
							 * 
							 * 
							 * 
							 * ResultSet IBAN2 = lcl_ibanset.executeQuery(StrIBAN);
							 * 
							 * if (IBAN2.next()) { COUNTRYCODE = IBAN2.getString("country_cd") .trim();
							 * IBAN_brncd = IBAN2.getString("IBAN_brncd"); } else { new MsgBox(
							 * "Branch code setup is missing in IBAN_SETUP_TL"); } IBAN2 = lcl_ibanset2
							 * .executeQuery("select digits(HUB_brn_CD) as HUB_brn_CD,digits(HUB_ac_type) as HUB_ac_type,digits(HUB_cust_no) as HUB_cust_no,digits(HUB_run_no) as HUB_run_no,HUB_chk_digt,digits(HUB_brn_CD) as HUB_brn_CD,digits(HUB_ac_type) as HUB_ac_type,digits(HUB_cust_no) as HUB_cust_no,digits(HUB_run_no) as HUB_run_no,HUB_chk_digt  from C2I_BRANCH_MAP_CUST_TL where conv_brn_cd= "
							 * + this.Conventional_Brn +
							 * " and value(CONV_IBAN,'') !='' AND C2I_STATUS = 'N'  and   hub_ac_type in (select ac_type from "
							 * + Criteria + "acctyp_cond_tl where cond_cd = 1) with ur"); while
							 * (IBAN2.next()) { iban_acc = "HUB_IBAN"; brn_cd =
							 * IBAN2.getString("HUB_brn_CD"); ac_type = IBAN2.getString("HUB_ac_type");
							 * cust_no = IBAN2.getString("HUB_cust_no"); run_no =
							 * IBAN2.getString("HUB_run_no"); chk_digt = IBAN2.getString("HUB_chk_digt");
							 * 
							 * account = IBAN_brncd + ac_type + cust_no + run_no; iban_no =
							 * iban2.GenerateIBAN(account, COUNTRYCODE);
							 * 
							 * System.out.println("Hub account : "+ account);
							 * System.out.println("Hub IBAN_brncd : "+ IBAN_brncd);
							 * System.out.println("Hub iban_no : "+ iban_no);
							 * 
							 * System.out.println("StrIBAN Criteria : "+ Criteria);
							 * System.out.println("StrIBAN lcl_brncd : "+ lcl_brncd);
							 * System.out.println("StrIBAN : "+ StrIBAN);
							 * 
							 * lcl_ibanget .executeUpdate("update C2I_BRANCH_MAP_CUST_TL set " + iban_acc +
							 * " = '" + iban_no + "' where HUB_brn_CD = " + brn_cd + " and HUB_ac_type = " +
							 * ac_type + " and HUB_cust_no = " + cust_no + " and HUB_run_no = " + run_no +
							 * " and HUB_chk_digt = " + chk_digt + " " +
							 * " AND C2I_STATUS = 'N' AND CONV_BRN_CD = " + this.Conventional_Brn); }
							 * 
							 */

							// 1. Declare completely static query templates with ? parameter tokens
							String qryMergeOpt3 = "MERGE INTO C2I_BRANCH_MAP_CUST_TL X USING (SELECT * FROM C2I_BRANCH_MAP_CUST_TL) a "
									+ "ON (A.CONV_BRN_CD = X.CONV_BRN_CD AND a.CONV_AC_TYPE = x.CONV_AC_TYPE AND a.CONV_cust_no = x.CONV_cust_no "
									+ "AND A.CONV_run_no = X.CONV_run_no AND a.CONV_CHK_DIGT = x.CONV_CHK_DIGT AND VALUE(A.CONV_IBAN,'0') = VALUE(x.CONV_IBAN,'0') "
									+ "AND X.OPTION IN (3) AND X.CONV_BRN_CD = ?) " // Parameter 1
									+ "WHEN MATCHED THEN UPDATE SET (X.HUB_BRN_cd, X.HUB_AC_TYPE, X.HUB_CUST_NO, X.HUB_RUN_NO, X.HUB_CHK_DIGT, X.HUB_IBAN) = "
									+ "(?, a.CONV_AC_TYPE, x.CONV_cust_no, x.CONV_run_no, x.CONV_CHK_DIGT, x.CONV_IBAN)"; // Parameter
																															// 2

							String qryUpdateHubBrn = "UPDATE C2I_BRANCH_MAP_CUST_TL SET hub_brn_cd = ? WHERE CONV_BRN_CD = ? AND OPTION IN (3)";

							String qryUpdateIslChk = "UPDATE C2I_BRANCH_MAP_CUST_TL SET ISL_CHK_DIGT = RIGHT(((SUBSTR((LPAD(ISL_BRN_CD, 4, 0)),1,1) * 1) "
									+ "+ (SUBSTR((LPAD(ISL_BRN_CD, 4, 0)),2,1) * 2) + (SUBSTR((LPAD(ISL_BRN_CD, 4, 0)),3,1) * 1) + (SUBSTR((LPAD(ISL_BRN_CD, 4, 0)),4,1) * 2) "
									+ "+ (SUBSTR((LPAD(ISL_AC_TYPE, 4, 0)),1,1) * 3) + (SUBSTR((LPAD(ISL_AC_TYPE, 4, 0)),2,1) * 1) + (SUBSTR((LPAD(ISL_AC_TYPE, 4, 0)),3,1) * 2) "
									+ "+ (SUBSTR((LPAD(ISL_AC_TYPE, 4, 0)),4,1) * 1) + (SUBSTR((LPAD(ISL_CUST_NO, 6, 0)),1,1) * 2) + (SUBSTR((LPAD(ISL_CUST_NO, 6, 0)),2,1) * 1) "
									+ "+ (SUBSTR((LPAD(ISL_CUST_NO, 6, 0)),3,1) * 2) + (SUBSTR((LPAD(ISL_CUST_NO, 6, 0)),4,1) * 1) + (SUBSTR((LPAD(ISL_CUST_NO, 6, 0)),5,1) * 2) "
									+ "+ (SUBSTR((LPAD(ISL_CUST_NO, 6, 0)),6,1) * 1) + (SUBSTR((LPAD(ISL_RUN_NO, 2, 0)),1,1) * 2) + (SUBSTR((LPAD(ISL_RUN_NO, 2, 0)),2,1) * 1)), 1) "
									+ "WHERE OPTION IN (1,2) AND CONV_BRN_CD = ?";

							String qryUpdateHubChk = "UPDATE C2I_BRANCH_MAP_CUST_TL SET HUB_CHK_DIGT = RIGHT(((SUBSTR((LPAD(HUB_BRN_CD, 4, 0)),1,1) * 1) "
									+ "+ (SUBSTR((LPAD(HUB_BRN_CD, 4, 0)),2,1) * 2) + (SUBSTR((LPAD(HUB_BRN_CD, 4, 0)),3,1) * 1) + (SUBSTR((LPAD(HUB_BRN_CD, 4, 0)),4,1) * 2) "
									+ "+ (SUBSTR((LPAD(HUB_AC_TYPE, 4, 0)),1,1) * 3) + (SUBSTR((LPAD(HUB_AC_TYPE, 4, 0)),2,1) * 1) + (SUBSTR((LPAD(HUB_AC_TYPE, 4, 0)),3,1) * 2) "
									+ "+ (SUBSTR((LPAD(HUB_AC_TYPE, 4, 0)),4,1) * 1) + (SUBSTR((LPAD(HUB_CUST_NO, 6, 0)),1,1) * 2) + (SUBSTR((LPAD(HUB_CUST_NO, 6, 0)),2,1) * 1) "
									+ "+ (SUBSTR((LPAD(HUB_CUST_NO, 6, 0)),3,1) * 2) + (SUBSTR((LPAD(HUB_CUST_NO, 6, 0)),4,1) * 1) + (SUBSTR((LPAD(HUB_CUST_NO, 6, 0)),5,1) * 2) "
									+ "+ (SUBSTR((LPAD(HUB_CUST_NO, 6, 0)),6,1) * 1) + (SUBSTR((LPAD(HUB_RUN_NO, 2, 0)),1,1) * 2) + (SUBSTR((LPAD(HUB_RUN_NO, 2, 0)),2,1) * 1)), 1) "
									+ "WHERE OPTION IN (3,4) AND CONV_BRN_CD = ?";

							String qryGetHubIdent = "SELECT HUB_BRN_CD FROM C2I_BRANCH_MAP_CUST_TL WHERE C2I_STATUS = 'N' AND CONV_BRN_CD = ? AND HUB_BRN_CD IS NOT NULL WITH UR";

							String qryIbanSetup = "SELECT country_cd, IBAN_brncd FROM " + Criteria
									+ "iban_setup_tl WHERE brn_cd = ?";

							String qryGetIbanList = "SELECT DIGITS(HUB_brn_CD) AS HUB_brn_CD, DIGITS(HUB_ac_type) AS HUB_ac_type, DIGITS(HUB_cust_no) AS HUB_cust_no, "
									+ "DIGITS(HUB_run_no) AS HUB_run_no, HUB_chk_digt "
									+ "FROM C2I_BRANCH_MAP_CUST_TL WHERE conv_brn_cd = ? AND VALUE(CONV_IBAN,'') != '' AND C2I_STATUS = 'N' "
									+ "AND hub_ac_type IN (SELECT ac_type FROM " + Criteria
									+ "acctyp_cond_tl WHERE cond_cd = 1) WITH UR";

							String qryUpdateIban = "UPDATE C2I_BRANCH_MAP_CUST_TL SET HUB_IBAN = ? "
									+ "WHERE HUB_brn_CD = ? AND HUB_ac_type = ? AND HUB_cust_no = ? AND HUB_run_no = ? AND HUB_chk_digt = ? AND C2I_STATUS = 'N' AND CONV_BRN_CD = ?";

							// 2. Open resources securely using try-with-resources
							try (PreparedStatement pstmtMerge = gls_cls.cls_conn.prepareStatement(qryMergeOpt3);
									PreparedStatement pstmtUpdateHub = gls_cls.cls_conn
											.prepareStatement(qryUpdateHubBrn);
									PreparedStatement pstmtUpdateIsl = gls_cls.cls_conn
											.prepareStatement(qryUpdateIslChk);
									PreparedStatement pstmtUpdateHubC = gls_cls.cls_conn
											.prepareStatement(qryUpdateHubChk);
									PreparedStatement pstmtGetHubId = gls_cls.cls_conn.prepareStatement(qryGetHubIdent);
									PreparedStatement pstmtIbanSetup = gls_cls.cls_conn.prepareStatement(qryIbanSetup);
									PreparedStatement pstmtGetIban = gls_cls.cls_conn.prepareStatement(qryGetIbanList);
									PreparedStatement pstmtUpdateIban = gls_cls.cls_conn
											.prepareStatement(qryUpdateIban)) {

								// --- EXECUTE INITIAL MASS UPDATES ---
								pstmtMerge.setString(1, this.Conventional_Brn);
								pstmtMerge.setString(2, this.Conventional_Brn);
								pstmtMerge.executeUpdate();

								pstmtUpdateHub.setString(1, this.txt_HUB.getText().trim());
								pstmtUpdateHub.setString(2, this.Conventional_Brn);
								pstmtUpdateHub.executeUpdate();

								pstmtUpdateIsl.setString(1, this.Conventional_Brn);
								pstmtUpdateIsl.executeUpdate();

								pstmtUpdateHubC.setString(1, this.Conventional_Brn);
								pstmtUpdateHubC.executeUpdate();

								// --- PROCESS LOCAL INITIALIZATIONS ---
								IBAN_generator iban2 = new IBAN_generator();
								String lcl_brncd = this.Conventional_Brn;
								String COUNTRYCODE = "";
								String IBAN_brncd = "";

								pstmtGetHubId.setString(1, this.Conventional_Brn);
								try (ResultSet rsHubId = pstmtGetHubId.executeQuery()) {
									if (rsHubId.next()) {
										lcl_brncd = rsHubId.getString("HUB_BRN_CD");
									}
								}

								pstmtIbanSetup.setString(1, lcl_brncd);
								try (ResultSet rsIbanSet = pstmtIbanSetup.executeQuery()) {
									if (rsIbanSet.next()) {
										COUNTRYCODE = rsIbanSet.getString("country_cd").trim();
										IBAN_brncd = rsIbanSet.getString("IBAN_brncd");
									} else {
										new MsgBox("Branch code setup is missing in IBAN_SETUP_TL");
									}
								}

								// --- ITERATE INDIVIDUAL RECORDS LOOP ---
								pstmtGetIban.setString(1, this.Conventional_Brn);
								try (ResultSet rsIbanList = pstmtGetIban.executeQuery()) {
									while (rsIbanList.next()) {
										String brn_cd = rsIbanList.getString("HUB_brn_CD");
										String ac_type = rsIbanList.getString("HUB_ac_type");
										String cust_no = rsIbanList.getString("HUB_cust_no");
										String run_no = rsIbanList.getString("HUB_run_no");
										String chk_digt = rsIbanList.getString("HUB_chk_digt");

										String account = IBAN_brncd + ac_type + cust_no + run_no;
										String iban_no = iban2.GenerateIBAN(account, COUNTRYCODE);

										// Bind values sequentially to clear out the dynamic loops
										pstmtUpdateIban.setString(1, iban_no);
										pstmtUpdateIban.setString(2, brn_cd);
										pstmtUpdateIban.setString(3, ac_type);
										pstmtUpdateIban.setString(4, cust_no);
										pstmtUpdateIban.setString(5, run_no);
										pstmtUpdateIban.setString(6, chk_digt);
										pstmtUpdateIban.setString(7, this.Conventional_Brn);

										pstmtUpdateIban.executeUpdate();
									}
								}

							} catch (SQLException e) {
								e.printStackTrace();
								// Handle global transaction failure states here
							}

						}

						/*
						 * ResultSet rs_final_check = lcl_stmt4
						 * .executeQuery("SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL WHERE  C2I_STATUS = 'N' AND CONV_BRN_CD = "
						 * + this.Conventional_Brn +
						 * " AND ((VALUE(ISL_BRN_CD  ,HUB_BRN_CD   ,0) = 0 ) OR (VALUE(ISL_AC_TYPE  ,HUB_AC_TYPE   ,0) = 0 )  OR (VALUE(ISL_CUST_NO  ,HUB_CUST_NO   ,0) = 0 )  OR (VALUE(ISL_RUN_NO  ,HUB_RUN_NO   ,-1) = -1 )  OR (VALUE(ISL_CHK_DIGT  ,HUB_CHK_DIGT   ,-1) = -1 )) "
						 * ); if (!rs_final_check.next()) { ResultSet rs1 = lcl_stmt3
						 * .executeQuery("SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = " +
						 * this.Conventional_Brn +
						 * " AND C2I_STATUS = 'N' AND HUB_CUST_NO !=50008 and HUB_CUST_NO < 900000 with ur"
						 * ); if (rs1.next()) { cls_stmt2 .executeUpdate("UPDATE  " + Criteria +
						 * "custno_ctrl_tl SET CUST_NO = (SELECT MAX(HUB_CUST_NO)+1 AS C_M FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = "
						 * + this.Conventional_Brn +
						 * " AND HUB_CUST_NO !=50008 and HUB_CUST_NO < 900000 AND C2I_STATUS = 'N') WHERE BRN_CD = "
						 * + HUB_BRN_CD); }
						 * 
						 * 
						 * //////////////////////////////// String TARGET_BOX = "";
						 * 
						 * ResultSet rs9 = lcl_stmt3.
						 * executeQuery("SELECT DISTINCT TRG_DBNAME AS TARGET_BOX FROM C2I_MIGRATION_TABLES WHERE  ISACTIVE = 'Y' with ur"
						 * ); //ResultSet rs9 = lcl_stmt3.
						 * executeQuery("SELECT DISTINCT TRG_DBNAME AS TARGET_BOX FROM C2I_MIGRATION_TABLES WHERE  ISACTIVE = 'Z' with ur"
						 * );
						 * 
						 * while (rs9.next()) {
						 * 
						 * TARGET_BOX = rs9.getString("TARGET_BOX");
						 * 
						 * 
						 * String Servername = ""; ResultSet rs_conv = lcl_stmt.
						 * executeQuery("SELECT SERVERNAME FROM SYSCAT.SERVERS WHERE SERVERNAME  LIKE '%"
						 * +TARGET_BOX+"%'"); if (rs_conv.next()) { Servername =
						 * rs_conv.getString("SERVERNAME"); } String Schema = "DB2ADMIN";
						 * if(Servername.equals("OBSDB")) { Schema = "USERID"; }
						 * 
						 * String StrInsCustTl = "";
						 * 
						 * 
						 * StrInsCustTl = " INSERT INTO " + Servername.trim() +
						 * "."+Schema+".C2I_BRANCH_MAP_CUST_TL  " +
						 * " SELECT * FROM C2I_BRANCH_MAP_CUST_TL A " + " WHERE A.CONV_BRN_CD = " +
						 * Conventional_Brn + "  " + " AND NOT EXISTS ( SELECT 1 FROM " +
						 * Servername.trim() + "."+Schema+".C2I_BRANCH_MAP_CUST_TL B  " +
						 * " WHERE A.CONV_BRN_CD = B.CONV_BRN_CD    " +
						 * " AND A.CONV_AC_TYPE = B.CONV_AC_TYPE    " +
						 * " AND A.CONV_CUST_NO = B.CONV_CUST_NO    " +
						 * " AND A.CONV_RUN_NO = B.CONV_RUN_NO      " +
						 * " AND A.CONV_CHK_DIGT = B.CONV_CHK_DIGT  " + " AND B.CONV_BRN_CD = " +
						 * Conventional_Brn + ") " + " ";
						 * 
						 * 
						 * System.out.println("StrInsCustTl : "+ StrInsCustTl);
						 * cls_stmt2.executeUpdate(StrInsCustTl); }
						 * 
						 * 
						 * cls_stmt2
						 * .executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
						 * + patchName + "' AND conv_brn_cd = " + this.Conventional_Brn); } else {
						 * cls_stmt2
						 * .executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
						 * + patchName + "' AND conv_brn_cd = " + this.Conventional_Brn); return false;
						 * }
						 */

						// 1. Declare and pre-compile static SQL query string templates with ?
						// placeholders
						String qryFinalCheck = "SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL WHERE C2I_STATUS = 'N' AND CONV_BRN_CD = ? "
								+ "AND ((VALUE(ISL_BRN_CD, HUB_BRN_CD, 0) = 0) OR (VALUE(ISL_AC_TYPE, HUB_AC_TYPE, 0) = 0) "
								+ "OR (VALUE(ISL_CUST_NO, HUB_CUST_NO, 0) = 0) OR (VALUE(ISL_RUN_NO, HUB_RUN_NO, -1) = -1) "
								+ "OR (VALUE(ISL_CHK_DIGT, HUB_CHK_DIGT, -1) = -1))";

						String qryCheckCustRange = "SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = ? "
								+ "AND C2I_STATUS = 'N' AND HUB_CUST_NO != 50008 AND HUB_CUST_NO < 900000 WITH UR";

						String qryUpdateCustCtrl = "UPDATE " + Criteria + "custno_ctrl_tl SET CUST_NO = ("
								+ "  SELECT MAX(HUB_CUST_NO) + 1 FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = ? "
								+ "  AND HUB_CUST_NO != 50008 AND HUB_CUST_NO < 900000 AND C2I_STATUS = 'N'"
								+ ") WHERE BRN_CD = ?";

						String qryActiveBoxes = "SELECT DISTINCT TRG_DBNAME AS TARGET_BOX FROM C2I_MIGRATION_TABLES WHERE ISACTIVE = 'Y' WITH UR";
						// String qryActiveBoxes = "SELECT DISTINCT TRG_DBNAME AS TARGET_BOX FROM
						// C2I_MIGRATION_TABLES WHERE ISACTIVE = 'Z' WITH UR";

						String qryFindServer = "SELECT SERVERNAME FROM SYSCAT.SERVERS WHERE SERVERNAME LIKE ?";

						String qryUpdateSequence = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = ?, ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME "
								+ "WHERE PATCH_NAME = ? AND conv_brn_cd = ?";

						// 2. Open resources securely inside a primary try-with-resources architecture
						try (PreparedStatement pstmtFinalCheck = gls_cls.cls_conn.prepareStatement(qryFinalCheck);
								PreparedStatement pstmtCheckCust = gls_cls.cls_conn.prepareStatement(qryCheckCustRange);
								PreparedStatement pstmtUpdateCtrl = gls_cls.cls_conn
										.prepareStatement(qryUpdateCustCtrl);
								PreparedStatement pstmtActiveBoxes = gls_cls.cls_conn.prepareStatement(qryActiveBoxes);
								PreparedStatement pstmtFindServer = gls_cls.cls_conn.prepareStatement(qryFindServer);
								PreparedStatement pstmtUpdateSeq = gls_cls.cls_conn
										.prepareStatement(qryUpdateSequence)) {

							// 3. Bind the primary branch variable and execute the initial integrity check
							pstmtFinalCheck.setString(1, this.Conventional_Brn);

							try (ResultSet rs_final_check = pstmtFinalCheck.executeQuery()) {
								if (!rs_final_check.next()) { // Execution Path: Integrity Validation Passed

									// Validate if custom customer numbers exist in current mapping range
									pstmtCheckCust.setString(1, this.Conventional_Brn);
									try (ResultSet rs1 = pstmtCheckCust.executeQuery()) {
										if (rs1.next()) {
											pstmtUpdateCtrl.setString(1, this.Conventional_Brn);
											pstmtUpdateCtrl.setInt(2, HUB_BRN_CD);
											pstmtUpdateCtrl.executeUpdate();
										}
									}

									// Iterate across federated environments loop
									try (ResultSet rs9 = pstmtActiveBoxes.executeQuery()) {
										while (rs9.next()) {
											String targetBox = rs9.getString("TARGET_BOX");
											String servername = "";

											pstmtFindServer.setString(1, "%" + targetBox + "%");
											try (ResultSet rs_conv = pstmtFindServer.executeQuery()) {
												if (rs_conv.next()) {
													servername = rs_conv.getString("SERVERNAME");
												}
											}

											// Safely trim structural identifiers
											servername = (servername != null) ? servername.trim() : "";
											String schema = "OBSDB".equals(servername) ? "USERID" : "DB2ADMIN";

											if (!servername.isEmpty()) {
												// Dynamically build the distribution DML because the target server name
												// alters query parsing structures
												String strInsCustTl = "INSERT INTO " + servername + "." + schema
														+ ".C2I_BRANCH_MAP_CUST_TL "
														+ "SELECT * FROM C2I_BRANCH_MAP_CUST_TL A WHERE A.CONV_BRN_CD = ? "
														+ "AND NOT EXISTS ( " + "  SELECT 1 FROM " + servername + "."
														+ schema + ".C2I_BRANCH_MAP_CUST_TL B "
														+ "  WHERE A.CONV_BRN_CD = B.CONV_BRN_CD AND A.CONV_AC_TYPE = B.CONV_AC_TYPE "
														+ "  AND A.CONV_CUST_NO = B.CONV_CUST_NO AND A.CONV_RUN_NO = B.CONV_RUN_NO "
														+ "  AND A.CONV_CHK_DIGT = B.CONV_CHK_DIGT AND B.CONV_BRN_CD = ?"
														+ ")";

												System.out.println("StrInsCustTl: " + strInsCustTl);
												try (PreparedStatement pstmtDistribute = gls_cls.cls_conn
														.prepareStatement(strInsCustTl)) {
													pstmtDistribute.setString(1, this.Conventional_Brn);
													pstmtDistribute.setString(2, this.Conventional_Brn);
													pstmtDistribute.executeUpdate();
												}
											}
										}
									}

									// Flag patch workflow timeline sequence status as Successful ('Y')
									pstmtUpdateSeq.setString(1, "Y");
									pstmtUpdateSeq.setString(2, patchName);
									pstmtUpdateSeq.setString(3, this.Conventional_Brn);
									pstmtUpdateSeq.executeUpdate();

								} else { // Execution Path: Integrity Validation Failed (Null/Zero parameters found)

									// Flag patch workflow timeline sequence status as Incomplete ('N')
									pstmtUpdateSeq.setString(1, "N");
									pstmtUpdateSeq.setString(2, patchName);
									pstmtUpdateSeq.setString(3, this.Conventional_Brn);
									pstmtUpdateSeq.executeUpdate();
									return false;
								}
							}
						} catch (SQLException e) {
							e.printStackTrace();
							// Handle processing error exceptions or active transaction locks here
						}

					}
				}
			} else {
				System.out.println("Visual Account Mapping Starts; ");

				/*
				 * ResultSet rs_check_patch = lcl_stmt3
				 * .executeQuery("select 1 from C2I_BRANCH_MAP_SEQUENCE_TL where patch_name = '"
				 * + patchName + "' and status = 'N' AND conv_brn_cd = " +
				 * this.Conventional_Brn);
				 */

				String query = "SELECT 1 FROM C2I_BRANCH_MAP_SEQUENCE_TL WHERE patch_name = ? AND status = 'N' AND conv_brn_cd = ?";

				// Use try-with-resources to manage the PreparedStatement lifecycle
				// automatically
				PreparedStatement pstmtCheckPatch = gls_cls.cls_conn.prepareStatement(query);

				// Bind all parameters sequentially in their exact order of appearance
				pstmtCheckPatch.setString(1, patchName);
				pstmtCheckPatch.setString(2, this.Conventional_Brn); // Use setInt if your branch variable is a numeric
																		// primitive type

				ResultSet rs_check_patch = pstmtCheckPatch.executeQuery();

				if (!rs_check_patch.next()) {
					JOptionPane.showMessageDialog(null, "Patch Not Found/Status Not 'N' In Sequence Table");
				} else {

					/*
					 * lcl_stmt.
					 * executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N' WHERE patch_name = '"
					 * + patchName + "' AND conv_brn_cd = " + this.Conventional_Brn);
					 */

					// Use try-with-resources to manage the PreparedStatement lifecycle
					// automatically
					try (PreparedStatement pstmt = gls_cls.cls_conn.prepareStatement(
							"UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N' WHERE patch_name = ? AND conv_brn_cd = ?")) {

						// Bind parameters sequentially in their exact order of appearance
						pstmt.setString(1, patchName);
						pstmt.setString(2, this.Conventional_Brn); // Change to setInt if your branch variable is a
																	// numeric type

						// Execute the database update
						pstmt.executeUpdate();

					} catch (SQLException e) {
						e.printStackTrace();
						// Handle specific database connectivity or modification exceptions here
					}

					file_name = folder_name + "C2IIMPPROCESSACC_" + this.Conventional_Brn + ".wri";

					int CONV_BRN = 0;
					int CONV_AC_TYPE = 0;
					int CONV_CUST_NO = 0;
					int CONV_RUN_NO = 0;
					int CONV_CHK_DIGT = 0;
					int ISL_BRN_CD = 0;
					int HUB_BRN_CD = 0;

					String SRCTABLENAME = "";
					String TRGTABLENAME = "";
					String SRC_DBNAME = "";
					String TRG_DBNAME = "";
					String TABLE_SEQ = "";
					String Q1_DATA_INSERT_STG = "";
					String Q2_DATA_UPD_STG = "";
					String Q3_DATA_INSERT_TRG = "";
					String Q4_DATA_UPD_TRG = "";
					String ISACTIVE = "";
					String STAGING_FLG = "";

					/*
					 * ResultSet lcl_rs2 = lcl_stmt3
					 * .executeQuery("select ISL_BRN_CD ,HUB_BRN_CD from C2I_BRANCH_MAP_TL where conv_brn_cd = "
					 * + this.Conventional_Brn); if (lcl_rs2.next()) { ISL_BRN_CD =
					 * lcl_rs2.getInt("ISL_BRN_CD"); }
					 * 
					 */

					// Try-with-resources handles automatic statement and cursor closure instantly
					// on exit
					try (PreparedStatement pstmt = gls_cls.cls_conn.prepareStatement(
							"SELECT ISL_BRN_CD, HUB_BRN_CD FROM C2I_BRANCH_MAP_TL WHERE conv_brn_cd = ?")) {

						// Bind the conventional branch parameter securely (Change to setInt if numeric)
						pstmt.setString(1, this.Conventional_Brn);

						try (ResultSet lcl_rs2 = pstmt.executeQuery()) {
							if (lcl_rs2.next()) {
								ISL_BRN_CD = lcl_rs2.getInt("ISL_BRN_CD");
								// HUB_BRN_CD can also be read here if needed downstream: HUB_BRN_CD =
								// lcl_rs2.getInt("HUB_BRN_CD");
							}
						}
					} catch (SQLException e) {
						e.printStackTrace();
						// Handle database connection or query processing faults here
					}

					if (ISL_BRN_CD != 0) {

						String Criteria = "";

						/*
						 * cls_stmt2
						 * .executeUpdate("MERGE INTO C2I_BRANCH_MAP_CUST_TL X  USING (SELECT * FROM C2I_BRANCH_MAP_CUST_TL WHERE OPTION = 1 AND C2I_STATUS = 'N' AND CONV_BRN_CD = "
						 * + this.Conventional_Brn + ") a " +
						 * " ON ( A.CONV_BRN_CD = X.CONV_BRN_CD AND a.CONV_AC_TYPE = x.CONV_AC_TYPE AND a.CONV_cust_no = x.CONV_cust_no  "
						 * +
						 * " AND  A.CONV_run_no = X.CONV_run_no AND a.CONV_CHK_DIGT = x.CONV_CHK_DIGT "
						 * + " AND value(A.CONV_IBAN,'0') = value(x.CONV_IBAN,'0') " +
						 * " AND X.OPTION in (1) AND X.CONV_BRN_CD = " + this.Conventional_Brn + ")  " +
						 * " WHEN MATCHED THEN " +
						 * " UPDATE SET (X.ISL_BRN_cd, X.ISL_AC_TYPE, X.ISL_CUST_NO, X.ISL_RUN_NO, X.ISL_CHK_DIGT, X.ISL_IBAN) = "
						 * + " ( " + ISL_BRN_CD +
						 * ", a.CONV_AC_TYPE, x.CONV_cust_no , x.CONV_run_no, x.CONV_CHK_DIGT, x.CONV_IBAN ) "
						 * );
						 * 
						 * 
						 * 
						 * IBAN_generator iban2 = new IBAN_generator();
						 * 
						 * String lcl_brncd = ""; String brn_cd = ""; String ac_type = ""; String
						 * SERVER_NAME = ""; String cust_no = ""; String run_no = ""; String chk_digt =
						 * ""; String COUNTRYCODE = ""; String IBAN_brncd = ""; String account = "";
						 * String iban_no = ""; String iban_acc = ""; lcl_brncd =
						 * this.txt_ISL.getText(); brn_cd = ""; ac_type = ""; cust_no = ""; run_no = "";
						 * chk_digt = ""; COUNTRYCODE = ""; IBAN_brncd = ""; account = ""; iban_no = "";
						 * iban_acc = ""; SERVER_NAME = "";
						 * 
						 * ResultSet BRN_IDENT2 = lcl_stmt7
						 * .executeQuery("select ISL_BRN_CD from C2I_BRANCH_MAP_CUST_TL  where CONV_BRN_CD =  "
						 * + this.Conventional_Brn + "  AND C2I_STATUS = 'N' " +
						 * " AND ISL_BRN_CD is not null with ur");
						 * 
						 * if (BRN_IDENT2.next()) { lcl_brncd = BRN_IDENT2.getString("ISL_BRN_CD"); }
						 * ResultSet IBAN2 = lcl_ibanset
						 * .executeQuery("select country_cd,IBAN_brncd from " + Criteria +
						 * " iban_setup_tl where brn_cd = " + lcl_brncd);
						 * 
						 * if (IBAN2.next()) { COUNTRYCODE = IBAN2.getString("country_cd").trim();
						 * IBAN_brncd = IBAN2.getString("IBAN_brncd"); } else { new MsgBox(
						 * "Branch code setup is missing in IBAN_SETUP_TL"); }
						 * 
						 * IBAN2 = lcl_ibanset2
						 * .executeQuery("select digits(ISL_BRN_CD) as ISL_BRN_CD,  digits(ISL_AC_TYPE) as ISL_AC_TYPE, digits(ISL_CUST_NO) as ISL_CUST_NO, digits(ISL_RUN_NO) as ISL_RUN_NO,  ISL_CHK_DIGT  from C2I_BRANCH_MAP_CUST_TL  where conv_brn_cd= "
						 * + this.Conventional_Brn + " AND C2I_STATUS = 'N' " +
						 * " and value(CONV_IBAN,'') !='' " +
						 * " and   ISL_AC_TYPE in (select ac_type from " + " " + Criteria + " " +
						 * " acctyp_cond_tl " + " where cond_cd = 1) with ur"); while (IBAN2.next()) {
						 * iban_acc = "ISL_IBAN"; brn_cd = IBAN2.getString("ISL_BRN_CD"); ac_type =
						 * IBAN2.getString("ISL_AC_TYPE"); cust_no = IBAN2.getString("ISL_CUST_NO");
						 * run_no = IBAN2.getString("ISL_RUN_NO"); chk_digt =
						 * IBAN2.getString("ISL_CHK_DIGT");
						 * 
						 * account = IBAN_brncd + ac_type + cust_no + run_no; iban_no =
						 * iban2.GenerateIBAN(account, COUNTRYCODE);
						 * 
						 * lcl_ibanget .executeUpdate("update C2I_BRANCH_MAP_CUST_TL set " + iban_acc +
						 * " = '" + iban_no + "' where ISL_BRN_CD = " + brn_cd + " and ISL_AC_TYPE = " +
						 * ac_type + " and ISL_CUST_NO = " + cust_no + " and ISL_RUN_NO = " + run_no +
						 * " and ISL_CHK_DIGT = " + chk_digt + " AND C2I_STATUS = 'N' "); }
						 */

						// 1. Define entirely static query templates with positional ? placeholder
						// markers
						String qryMerge = "MERGE INTO C2I_BRANCH_MAP_CUST_TL X "
								+ "USING (SELECT * FROM C2I_BRANCH_MAP_CUST_TL WHERE OPTION = 1 AND C2I_STATUS = 'N' AND CONV_BRN_CD = ?) a " // Parameter
																																				// 1
								+ "ON (A.CONV_BRN_CD = X.CONV_BRN_CD AND a.CONV_AC_TYPE = x.CONV_AC_TYPE AND a.CONV_cust_no = x.CONV_cust_no "
								+ "AND A.CONV_run_no = X.CONV_run_no AND a.CONV_CHK_DIGT = x.CONV_CHK_DIGT AND VALUE(A.CONV_IBAN,'0') = VALUE(x.CONV_IBAN,'0') "
								+ "AND X.OPTION IN (1) AND X.CONV_BRN_CD = ?) " // Parameter 2
								+ "WHEN MATCHED THEN "
								+ "UPDATE SET (X.ISL_BRN_cd, X.ISL_AC_TYPE, X.ISL_CUST_NO, X.ISL_RUN_NO, X.ISL_CHK_DIGT, X.ISL_IBAN) = "
								+ "(?, a.CONV_AC_TYPE, x.CONV_cust_no, x.CONV_run_no, x.CONV_CHK_DIGT, x.CONV_IBAN)"; // Parameter
																														// 3

						String qryGetBrnIdent = "SELECT ISL_BRN_CD FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = ? AND C2I_STATUS = 'N' AND ISL_BRN_CD IS NOT NULL WITH UR";

						String qryIbanSetup = "SELECT country_cd, IBAN_brncd FROM " + Criteria
								+ "iban_setup_tl WHERE brn_cd = ?";

						String qryGetIbanList = "SELECT DIGITS(ISL_BRN_CD) AS ISL_BRN_CD, DIGITS(ISL_AC_TYPE) AS ISL_AC_TYPE, DIGITS(ISL_CUST_NO) AS ISL_CUST_NO, "
								+ "DIGITS(ISL_RUN_NO) AS ISL_RUN_NO, ISL_CHK_DIGT "
								+ "FROM C2I_BRANCH_MAP_CUST_TL WHERE conv_brn_cd = ? AND C2I_STATUS = 'N' AND VALUE(CONV_IBAN,'') != '' "
								+ "AND ISL_AC_TYPE IN (SELECT ac_type FROM " + Criteria
								+ "acctyp_cond_tl WHERE cond_cd = 1) WITH UR";

						String qryUpdateIban = "UPDATE C2I_BRANCH_MAP_CUST_TL SET ISL_IBAN = ? "
								+ "WHERE ISL_BRN_CD = ? AND ISL_AC_TYPE = ? AND ISL_CUST_NO = ? AND ISL_RUN_NO = ? AND ISL_CHK_DIGT = ? AND C2I_STATUS = 'N'";

						// Local system tracker initializations
						IBAN_generator iban2 = new IBAN_generator();
						String lcl_brncd = this.txt_ISL.getText().trim();
						String COUNTRYCODE = "";
						String IBAN_brncd = "";

						// 2. Open resources securely inside a multi-layered try-with-resources
						// architecture
						try (PreparedStatement pstmtMerge = gls_cls.cls_conn.prepareStatement(qryMerge);
								PreparedStatement pstmtGetBrnId = gls_cls.cls_conn.prepareStatement(qryGetBrnIdent);
								PreparedStatement pstmtIbanSetup = gls_cls.cls_conn.prepareStatement(qryIbanSetup);
								PreparedStatement pstmtGetIban = gls_cls.cls_conn.prepareStatement(qryGetIbanList);
								PreparedStatement pstmtUpdateIban = gls_cls.cls_conn.prepareStatement(qryUpdateIban)) {

							// 3. Execute the mass balance and account layout MERGE operation
							pstmtMerge.setString(1, this.Conventional_Brn);
							pstmtMerge.setString(2, this.Conventional_Brn);
							pstmtMerge.setInt(3, ISL_BRN_CD); // Using primitive numerical integer bindings natively
							pstmtMerge.executeUpdate();

							// 4. Extract targeted branch identities securely
							pstmtGetBrnId.setString(1, this.Conventional_Brn);
							try (ResultSet rsBrnIdent = pstmtGetBrnId.executeQuery()) {
								if (rsBrnIdent.next()) {
									lcl_brncd = rsBrnIdent.getString("ISL_BRN_CD");
								}
							}

							// 5. Fetch IBAN global setup variables matching your system configurations
							pstmtIbanSetup.setString(1, lcl_brncd);
							try (ResultSet rsIbanSetup = pstmtIbanSetup.executeQuery()) {
								if (rsIbanSetup.next()) {
									COUNTRYCODE = rsIbanSetup.getString("country_cd").trim();
									IBAN_brncd = rsIbanSetup.getString("IBAN_brncd");
								} else {
									new MsgBox("Branch code setup is missing in IBAN_SETUP_TL");
								}
							}

							// 6. Pre-bind extraction parameters and process the target record list inside
							// the loop
							pstmtGetIban.setString(1, this.Conventional_Brn);
							try (ResultSet rsIbanList = pstmtGetIban.executeQuery()) {
								while (rsIbanList.next()) {
									String brn_cd = rsIbanList.getString("ISL_BRN_CD");
									String ac_type = rsIbanList.getString("ISL_AC_TYPE");
									String cust_no = rsIbanList.getString("ISL_CUST_NO");
									String run_no = rsIbanList.getString("ISL_RUN_NO");
									String chk_digt = rsIbanList.getString("ISL_CHK_DIGT");

									String account = IBAN_brncd + ac_type + cust_no + run_no;
									String iban_no = iban2.GenerateIBAN(account, COUNTRYCODE);

									// Bind values sequentially to safely execute the pre-compiled updating stream
									pstmtUpdateIban.setString(1, iban_no);
									pstmtUpdateIban.setString(2, brn_cd);
									pstmtUpdateIban.setString(3, ac_type);
									pstmtUpdateIban.setString(4, cust_no);
									pstmtUpdateIban.setString(5, run_no);
									pstmtUpdateIban.setString(6, chk_digt);

									pstmtUpdateIban.executeUpdate();
								}
							}
						} catch (SQLException e) {
							e.printStackTrace();
							// Handle global transaction failure states here
						}

					}

					/*
					 * ResultSet rs_final_check = lcl_stmt4
					 * .executeQuery("SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL  WHERE  CONV_BRN_CD = " +
					 * this.Conventional_Brn + " " +
					 * " AND ((VALUE(ISL_BRN_CD  ,HUB_BRN_CD   ,0) = 0 ) " +
					 * " OR (VALUE(ISL_AC_TYPE  ,HUB_AC_TYPE   ,0) = 0 )  " +
					 * " OR (VALUE(ISL_CUST_NO  ,HUB_CUST_NO   ,0) = 0 )  " +
					 * " OR (VALUE(ISL_RUN_NO  ,HUB_RUN_NO   ,-1) = -1 )  " +
					 * " OR (VALUE(ISL_CHK_DIGT  ,HUB_CHK_DIGT   ,-1) = -1 )) AND C2I_STATUS = 'N' "
					 * ); if (!rs_final_check.next()) { cls_stmt2.executeUpdate(
					 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
					 * + patchName + "' AND conv_brn_cd = " + this.Conventional_Brn); } else {
					 * cls_stmt2.executeUpdate(
					 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
					 * + patchName + "' AND conv_brn_cd = " + this.Conventional_Brn); return false;
					 * }
					 */

					String qryFinalCheck = "SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = ? "
							+ "AND ((VALUE(ISL_BRN_CD, HUB_BRN_CD, 0) = 0) OR (VALUE(ISL_AC_TYPE, HUB_AC_TYPE, 0) = 0) "
							+ "OR (VALUE(ISL_CUST_NO, HUB_CUST_NO, 0) = 0) OR (VALUE(ISL_RUN_NO, HUB_RUN_NO, -1) = -1) "
							+ "OR (VALUE(ISL_CHK_DIGT, HUB_CHK_DIGT, -1) = -1)) AND C2I_STATUS = 'N'";

					String qryUpdateSequence = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = ?, ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME "
							+ "WHERE PATCH_NAME = ? AND conv_brn_cd = ?";

					System.out.println(
							"Executing parameterized final integrity validation and sequence tracking update.");

					// Open pre-compiled statements in a try-with-resources layout to completely
					// avoid resource leaks
					try (PreparedStatement pstmtCheck = gls_cls.cls_conn.prepareStatement(qryFinalCheck);
							PreparedStatement pstmtUpdate = gls_cls.cls_conn.prepareStatement(qryUpdateSequence)) {

						// 1. Bind structural input parameter to check for incomplete migrations
						pstmtCheck.setString(1, this.Conventional_Brn);

						try (ResultSet rs_final_check = pstmtCheck.executeQuery()) {
							if (!rs_final_check.next()) {
								// Path A: Validation passed, flag sequence record as successful ('Y')
								pstmtUpdate.setString(1, "Y");
								pstmtUpdate.setString(2, patchName);
								pstmtUpdate.setString(3, this.Conventional_Brn);
								pstmtUpdate.executeUpdate();
							} else {
								// Path B: Unmapped properties found, flag record as incomplete ('N')
								pstmtUpdate.setString(1, "N");
								pstmtUpdate.setString(2, patchName);
								pstmtUpdate.setString(3, this.Conventional_Brn);
								pstmtUpdate.executeUpdate();
								return false;
							}
						}
					} catch (SQLException e) {
						e.printStackTrace();
						// Handle query processing errors or locking exceptions here
					}

				}

			}

		} catch (Exception e) {
			e.printStackTrace();
			System.out.print("Error while processing data");
			return false;
		}

		return true;
	}

	public void update_QryLogTl(String query, String patch_name, String lcl_brncd, String brn_tdate) throws Exception {
		try {
			/*
			 * Statement lcl_stmtqry = cls_conn.createStatement();
			 * 
			 * lcl_stmtqry.
			 * executeUpdate("insert into C2I_QRY_LOG_TL (brn_cd,POST_DT,POST_TIME,QUERY,TERMINAL_ID,Patch_name,windows_id) values("
			 * +lcl_brncd+",current date,current time,'"+cls_format_class.replace(query)+
			 * "','"+java.net.InetAddress.getLocalHost().getHostAddress()+"'"
			 * +",'"+cls_format_class.replace(patch_name)+"','"+System.getProperty(
			 * "user.name")+"' )");
			 * 
			 * lcl_stmtqry.close();
			 */

			String insertLogSql = "INSERT INTO C2I_QRY_LOG_TL (BRN_CD, POST_DT, POST_TIME, QUERY, TERMINAL_ID, PATCH_NAME, WINDOWS_ID) "
					+ "VALUES (?, CURRENT DATE, CURRENT TIME, ?, ?, ?, ?)";

			try (PreparedStatement pstmt = gls_cls.cls_conn.prepareStatement(insertLogSql)) {
				// Set parameters
				pstmt.setString(1, lcl_brncd);
				pstmt.setString(2, cls_format_class.replace(query));
				pstmt.setString(3, java.net.InetAddress.getLocalHost().getHostAddress());
				pstmt.setString(4, cls_format_class.replace(patch_name));
				pstmt.setString(5, System.getProperty("user.name"));

				pstmt.executeUpdate();

			} catch (Exception e) {
				e.printStackTrace();
			}

		} catch (Exception e) {
			System.out.println(query);
			throw new SQLException("update_QryLogTl:" + e);
		}
		return;
	}

	protected void handle_btnOk_actionPerformed(ActionEvent arg0) {
		try {
			this.gls_cls.cls_conn = getConnection();
			/*
			 * ResultSet lcl_rs = null; ResultSet lcl_rs1 = null; Statement lcl_stmt =
			 * this.gls_cls.cls_conn.createStatement();
			 */
			this.btnProcess.setEnabled(false);

			boolean res = imp_data(this.lcl_upload_filePath);
			this.btnOk.setEnabled(false);

			if (res) {
				this.btnOk.setEnabled(false);
				new MsgBox("Data Uploaded Successfully.");
				this.button.setEnabled(false);
				this.btnProcess.setEnabled(true);
			} else {
				new MsgBox("Upload Failed.");
				this.btnOk.setEnabled(true);
				this.btnProcess.setEnabled(false);
			}
		} catch (Exception e) {
			e.printStackTrace();
			try {
				this.gls_cls.cls_conn.rollback();
			} catch (Exception e2) {
				JOptionPane.showMessageDialog(null, e.getMessage().toString());
			}
		}
	}

	private boolean DormancyRemoval() {
		try {

			// Statement lcl_stmt_1 = this.gls_cls.cls_conn.createStatement();
			// Statement lcl_stmt_22 = this.gls_cls.cls_conn.createStatement();

			this.Conventional_Brn = this.txt_conv.getText();
			cls_format_class = new FormatClass();
			this.gls_cls.cls_terminalid = InetAddress.getLocalHost().getHostAddress();

			Conventional_Brn = this.cls_format_class.lPad(txt_conv.getText(), 4, "0").trim();

			/*
			 * String StrInsHt = " " + " INSERT INTO ACC_COND_HT " + "  SELECT " +
			 * " A.CONV_BRN_CD , A.CONV_AC_TYPE , A.CONV_CUST_NO, A.CONV_RUN_NO, C.CND_CD, A.CONV_CHK_DIGT, "
			 * //+ " "+cls_format_class.GetTranNo(gls_cls,Conventional_Brn) +" AS TRAN_NO, "
			 * + + " (NEXT VALUE FOR TRANNO_AHBS_SEQ_"+Conventional_Brn+") AS TRAN_NO, " +
			 * " NULL AS REF_NO, 'SYSTEM' AS USER_ID, " +
			 * " CURRENT DATE AS POST_DT , CURRENT TIME AS POST_TIME, 'SYSTEM' AS AUTH_BY, "
			 * +
			 * " CURRENT DATE AS AUTH_DATE, CURRENT TIME AS AUTH_TIME,                     "
			 * + " '"+gls_cls.
			 * cls_terminalid+"' AS TERMINAL_ID, 'D' AS TRAN_TYPE,'REMOVED AS PER CUSTOMER CONCERNED' AS SPCOND_REMARKS "
			 * +
			 * " FROM C2I_BRANCH_MAP_CUST_TL A,  ACC_COND_TL C, CONDTNTL D                 "
			 * + " WHERE A.CONV_BRN_CD = C.BRN_CD     " +
			 * " AND A.CONV_AC_TYPE = C.AC_TYPE     " +
			 * " AND A.CONV_CUST_NO = C.CUST_NO     " +
			 * " AND A.CONV_RUN_NO = C.RUN_NO       " +
			 * " AND A.CONV_CHK_DIGT = C.CHK_DIGT   " +
			 * " AND A.C2I_STATUS = 'N'             " +
			 * " AND C.CND_CD = D.CND_CD            " + " AND C.CND_CD = 13           " +
			 * " AND C.BRN_CD = "+Conventional_Brn +" " + " AND A.OPTION = 1     " +
			 * "AND C.CUST_NO " +
			 * "NOT IN (SELECT CUST_NO FROM ACC_COND_TL D WHERE D.BRN_CD = A.CONV_BRN_CD AND D.AC_TYPE =A.CONV_AC_TYPE AND D.CUST_NO = A.CONV_CUST_NO "
			 * +
			 * "AND D.RUN_NO = A.CONV_RUN_NO AND D.CHK_DIGT = A.CONV_CHK_DIGT AND D.CND_CD IN (16))            "
			 * + " ";
			 * 
			 * System.out.println("StrInsHt : "+ StrInsHt);
			 * lcl_stmt_1.executeUpdate(StrInsHt);
			 */

			// 1. Build the query template. Keep structural sequence injection inline, but
			// use placeholders for data values.
			String strInsHt = "INSERT INTO ACC_COND_HT "
					+ "SELECT A.CONV_BRN_CD, A.CONV_AC_TYPE, A.CONV_CUST_NO, A.CONV_RUN_NO, C.CND_CD, A.CONV_CHK_DIGT, "
					+ "(NEXT VALUE FOR TRANNO_AHBS_SEQ_" + Conventional_Brn + ") AS TRAN_NO, " // Sequence structural
																								// injection
					+ "NULL AS REF_NO, 'SYSTEM' AS USER_ID, CURRENT DATE AS POST_DT, CURRENT TIME AS POST_TIME, 'SYSTEM' AS AUTH_BY, "
					+ "CURRENT DATE AS AUTH_DATE, CURRENT TIME AS AUTH_TIME, ?, 'D' AS TRAN_TYPE, 'REMOVED AS PER CUSTOMER CONCERNED' AS SPCOND_REMARKS " // Parameter
																																							// 1
					+ "FROM C2I_BRANCH_MAP_CUST_TL A, ACC_COND_TL C, CONDTNTL D " + "WHERE A.CONV_BRN_CD = C.BRN_CD "
					+ "AND A.CONV_AC_TYPE = C.AC_TYPE " + "AND A.CONV_CUST_NO = C.CUST_NO "
					+ "AND A.CONV_RUN_NO = C.RUN_NO " + "AND A.CONV_CHK_DIGT = C.CHK_DIGT " + "AND A.C2I_STATUS = 'N' "
					+ "AND C.CND_CD = D.CND_CD " + "AND C.CND_CD = 13 " + "AND C.BRN_CD = ? " // Parameter 2
					+ "AND A.OPTION = 1 " + "AND C.CUST_NO NOT IN ("
					+ "  SELECT CUST_NO FROM ACC_COND_TL D WHERE D.BRN_CD = A.CONV_BRN_CD AND D.AC_TYPE = A.CONV_AC_TYPE "
					+ "  AND D.CUST_NO = A.CONV_CUST_NO AND D.RUN_NO = A.CONV_RUN_NO AND D.CHK_DIGT = A.CONV_CHK_DIGT AND D.CND_CD IN (16)"
					+ ")";

			System.out.println("Executing parameterized account condition tracking insertion on ACC_COND_HT");

			// 2. Open statement using try-with-resources to manage server handles
			// automatically
			try (PreparedStatement pstmtHt = gls_cls.cls_conn.prepareStatement(strInsHt)) {

				// 3. Bind all arguments sequentially based on position tracking markers
				pstmtHt.setString(1, gls_cls.cls_terminalid);
				pstmtHt.setString(2, Conventional_Brn); // Change to setInt if branch maps to a numeric column

				// 4. Run database updates safely
				pstmtHt.executeUpdate();

			} catch (SQLException e) {
				e.printStackTrace();
				// Handle index constraints, duplicate key errors, or connectivity drops here
			}

			/*
			 * 
			 * String StrUp = "";
			 * 
			 * 
			 * StrUp =
			 * " INSERT INTO ACCOUNT_ACTIVITY_TL  (DOCUMENTTYPE, DOCUMENT_NO, ACTIVITY_DATE, ACTIVITY_TIME, CHANNEL_ID, "
			 * + " BRN_CD, AC_TYPE, CUST_NO, RUN_NO, CHK_DIGT, " +
			 * " ACTIVITY_CODE, REMARKS, ACTION, POST_DATE, POST_TIME) " + "  SELECT  " +
			 * " 'AC' AS DOCUMENTTYPE ," +
			 * " LEFT(DIGITS(A.CONV_BRN_CD),4) || LEFT(DIGITS(A.CONV_AC_TYPE),4) ||  LEFT(DIGITS(A.CONV_CUST_NO),6) || LEFT(DIGITS(A.CONV_RUN_NO),2) || A.CONV_CHK_DIGT AS DOCUMENT_NO, "
			 * + " CURRENT DATE AS ACTIVITY_DATE, " + " CURRENT TIME AS ACTIVITY_TIME , " +
			 * " 'C2I' AS CHANNEL_ID, " +
			 * " A.CONV_BRN_CD , A.CONV_AC_TYPE , A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, "
			 * + " 'LOGIN' AS LOGIN, " +
			 * " 'DORMANCY NOT MARKED,NON FINANCIAL ACTIVITY FOUND' AS REMARKS, " +
			 * " 'INSERT' AS ACTION, " + " CURRENT DATE AS POST_DATE ," +
			 * " CURRENT TIME AS POST_TIME" +
			 * " FROM C2I_BRANCH_MAP_CUST_TL A,  ACC_COND_TL C, CONDTNTL D                 "
			 * + " WHERE A.CONV_BRN_CD = C.BRN_CD     " +
			 * " AND A.CONV_AC_TYPE = C.AC_TYPE     " +
			 * " AND A.CONV_CUST_NO = C.CUST_NO     " +
			 * " AND A.CONV_RUN_NO = C.RUN_NO       " +
			 * " AND A.CONV_CHK_DIGT = C.CHK_DIGT   " +
			 * " AND A.C2I_STATUS = 'N'             " +
			 * " AND C.CND_CD = D.CND_CD            " + " AND C.CND_CD = 13           " +
			 * " AND C.BRN_CD = "+Conventional_Brn +" " + " AND A.OPTION = 1 " +
			 * "AND C.CUST_NO " + "NOT IN (SELECT CUST_NO FROM ACC_COND_TL D " +
			 * "WHERE D.BRN_CD = A.CONV_BRN_CD AND D.AC_TYPE =A.CONV_AC_TYPE AND D.CUST_NO = A.CONV_CUST_NO "
			 * +
			 * "AND D.RUN_NO = A.CONV_RUN_NO AND D.CHK_DIGT = A.CONV_CHK_DIGT AND D.CND_CD IN (16))    "
			 * + "";
			 * 
			 * System.out.println("StrUp : "+ StrUp); lcl_stmt_1.executeUpdate(StrUp);
			 */

			// 1. Define a completely static SQL query template using a ? placeholder
			String strUp = "INSERT INTO ACCOUNT_ACTIVITY_TL (DOCUMENTTYPE, DOCUMENT_NO, ACTIVITY_DATE, ACTIVITY_TIME, CHANNEL_ID, "
					+ "BRN_CD, AC_TYPE, CUST_NO, RUN_NO, CHK_DIGT, ACTIVITY_CODE, REMARKS, ACTION, POST_DATE, POST_TIME) "
					+ "SELECT " + "'AC' AS DOCUMENTTYPE, "
					+ "LEFT(DIGITS(A.CONV_BRN_CD),4) || LEFT(DIGITS(A.CONV_AC_TYPE),4) || LEFT(DIGITS(A.CONV_CUST_NO),6) || LEFT(DIGITS(A.CONV_RUN_NO),2) || A.CONV_CHK_DIGT AS DOCUMENT_NO, "
					+ "CURRENT DATE AS ACTIVITY_DATE, " + "CURRENT TIME AS ACTIVITY_TIME, " + "'C2I' AS CHANNEL_ID, "
					+ "A.CONV_BRN_CD, A.CONV_AC_TYPE, A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, "
					+ "'LOGIN' AS LOGIN, " + "'DORMANCY NOT MARKED,NON FINANCIAL ACTIVITY FOUND' AS REMARKS, "
					+ "'INSERT' AS ACTION, " + "CURRENT DATE AS POST_DATE, " + "CURRENT TIME AS POST_TIME "
					+ "FROM C2I_BRANCH_MAP_CUST_TL A, ACC_COND_TL C, CONDTNTL D " + "WHERE A.CONV_BRN_CD = C.BRN_CD "
					+ "AND A.CONV_AC_TYPE = C.AC_TYPE " + "AND A.CONV_CUST_NO = C.CUST_NO "
					+ "AND A.CONV_RUN_NO = C.RUN_NO " + "AND A.CONV_CHK_DIGT = C.CHK_DIGT " + "AND A.C2I_STATUS = 'N' "
					+ "AND C.CND_CD = D.CND_CD " + "AND C.CND_CD = 13 " + "AND C.BRN_CD = ? " // Parameter placeholder
					+ "AND A.OPTION = 1 " + "AND C.CUST_NO NOT IN (" + "  SELECT CUST_NO FROM ACC_COND_TL D "
					+ "  WHERE D.BRN_CD = A.CONV_BRN_CD AND D.AC_TYPE = A.CONV_AC_TYPE AND D.CUST_NO = A.CONV_CUST_NO "
					+ "  AND D.RUN_NO = A.CONV_RUN_NO AND D.CHK_DIGT = A.CONV_CHK_DIGT AND D.CND_CD IN (16)" + ")";

			System.out.println("Executing parameterized account activity batch insertion.");

			// 2. Use try-with-resources to automatically close the PreparedStatement
			try (PreparedStatement pstmtUp = gls_cls.cls_conn.prepareStatement(strUp)) {

				// 3. Bind the branch parameter safely (Use setInt if your column schema is
				// numeric)
				pstmtUp.setString(1, Conventional_Brn);

				// 4. Run the update
				pstmtUp.executeUpdate();

			} catch (SQLException e) {
				e.printStackTrace();
				// Handle index constraints or database connectivity drop exceptions here
			}

			/*
			 * String StrInsH
			 * =" INSERT INTO ACCOUNT_ACTIVITY_HT  (DOCUMENTTYPE, DOCUMENT_NO, ACTIVITY_DATE, ACTIVITY_TIME, CHANNEL_ID,  BRN_CD, AC_TYPE, CUST_NO, RUN_NO, CHK_DIGT,  ACTIVITY_CODE, REMARKS,  ACTION, POST_DATE, POST_TIME, HST_POST_DATE, HST_POST_TIME) "
			 * +
			 * " SELECT   'AC' AS DOCUMENTTYPE , LEFT(DIGITS(A.CONV_BRN_CD),4) || LEFT(DIGITS(A.CONV_AC_TYPE),4) ||  LEFT(DIGITS(A.CONV_CUST_NO),6) || LEFT(DIGITS(A.CONV_RUN_NO),2) ||"
			 * +
			 * " A.CONV_CHK_DIGT AS DOCUMENT_NO,  CURRENT DATE AS ACTIVITY_DATE,  CURRENT TIME AS ACTIVITY_TIME ,  "
			 * +
			 * " 'C2I' AS CHANNEL_ID,  A.CONV_BRN_CD , A.CONV_AC_TYPE , A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT,  'LOGIN' AS LOGIN,  'DORMANCY NOT MARKED,NON FINANCIAL ACTIVITY FOUND' AS REMARKS, "
			 * +
			 * " 'INSERT' AS ACTION,  CURRENT DATE AS POST_DATE , CURRENT TIME AS POST_TIME,  CURRENT DATE AS HST_POST_DATE , CURRENT TIME AS HST_POST_TIME  FROM C2I_BRANCH_MAP_CUST_TL A,  ACC_COND_TL C, CONDTNTL D  "
			 * +
			 * " WHERE A.CONV_BRN_CD = C.BRN_CD      AND A.CONV_AC_TYPE = C.AC_TYPE      AND A.CONV_CUST_NO = C.CUST_NO "
			 * +
			 * " AND A.CONV_RUN_NO = C.RUN_NO        AND A.CONV_CHK_DIGT = C.CHK_DIGT    AND A.C2I_STATUS = 'N' "
			 * +
			 * " AND C.CND_CD = D.CND_CD             AND C.CND_CD = 13            AND C.BRN_CD ="
			 * +Conventional_Brn + " AND A.OPTION = 1  " +
			 * " AND C.CUST_NO  NOT IN (SELECT CUST_NO FROM ACC_COND_TL D WHERE D.BRN_CD = A.CONV_BRN_CD AND D.AC_TYPE =A.CONV_AC_TYPE "
			 * +
			 * "AND D.CUST_NO = A.CONV_CUST_NO AND D.RUN_NO = A.CONV_RUN_NO AND D.CHK_DIGT = A.CONV_CHK_DIGT AND D.CND_CD IN (16))"
			 * ;
			 * 
			 * 
			 * 
			 * 
			 * 
			 * System.out.println("StrInsH : "+ StrInsH); lcl_stmt_1.executeUpdate(StrInsH);
			 */

			String strInsH = "INSERT INTO ACCOUNT_ACTIVITY_HT (DOCUMENTTYPE, DOCUMENT_NO, ACTIVITY_DATE, ACTIVITY_TIME, CHANNEL_ID, BRN_CD, AC_TYPE, CUST_NO, RUN_NO, CHK_DIGT, ACTIVITY_CODE, REMARKS, ACTION, POST_DATE, POST_TIME, HST_POST_DATE, HST_POST_TIME) "
					+ "SELECT 'AC' AS DOCUMENTTYPE, LEFT(DIGITS(A.CONV_BRN_CD),4) || LEFT(DIGITS(A.CONV_AC_TYPE),4) || LEFT(DIGITS(A.CONV_CUST_NO),6) || LEFT(DIGITS(A.CONV_RUN_NO),2) || A.CONV_CHK_DIGT AS DOCUMENT_NO, "
					+ "CURRENT DATE AS ACTIVITY_DATE, CURRENT TIME AS ACTIVITY_TIME, 'C2I' AS CHANNEL_ID, A.CONV_BRN_CD, A.CONV_AC_TYPE, A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, 'LOGIN' AS LOGIN, 'DORMANCY NOT MARKED,NON FINANCIAL ACTIVITY FOUND' AS REMARKS, "
					+ "'INSERT' AS ACTION, CURRENT DATE AS POST_DATE, CURRENT TIME AS POST_TIME, CURRENT DATE AS HST_POST_DATE, CURRENT TIME AS HST_POST_TIME "
					+ "FROM C2I_BRANCH_MAP_CUST_TL A, ACC_COND_TL C, CONDTNTL D "
					+ "WHERE A.CONV_BRN_CD = C.BRN_CD AND A.CONV_AC_TYPE = C.AC_TYPE AND A.CONV_CUST_NO = C.CUST_NO "
					+ "AND A.CONV_RUN_NO = C.RUN_NO AND A.CONV_CHK_DIGT = A.CONV_CHK_DIGT AND A.C2I_STATUS = 'N' "
					+ "AND C.CND_CD = D.CND_CD AND C.CND_CD = 13 AND C.BRN_CD = ? AND A.OPTION = 1 "
					+ "AND C.CUST_NO NOT IN (SELECT D2.CUST_NO FROM ACC_COND_TL D2 WHERE D2.BRN_CD = A.CONV_BRN_CD AND D2.AC_TYPE = A.CONV_AC_TYPE AND D2.CUST_NO = A.CONV_CUST_NO AND D2.RUN_NO = A.CONV_RUN_NO AND D2.CHK_DIGT = A.CONV_CHK_DIGT AND D2.CND_CD IN (16))";

			System.out.println("Executing parameterized account activity history batch insertion.");

			try (PreparedStatement pstmtIns = gls_cls.cls_conn.prepareStatement(strInsH)) {

				// Bind the branch filter parameter securely
				pstmtIns.setString(1, this.Conventional_Brn); // Switch to setInt if your column schema is numeric

				pstmtIns.executeUpdate();

			} catch (SQLException e) {
				e.printStackTrace();
			}

			/*
			 * String StrDel = " ";
			 * 
			 * StrDel =
			 * " DELETE FROM ACC_COND_TL E WHERE (E.BRN_CD , E.AC_TYPE , E.CUST_NO, E.RUN_NO, E.CHK_DIGT, E.CND_CD) IN ( "
			 * + " SELECT   " +
			 * " A.CONV_BRN_CD , A.CONV_AC_TYPE , A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, C.CND_CD  "
			 * + " FROM C2I_BRANCH_MAP_CUST_TL A,  ACC_COND_TL C, CONDTNTL D " +
			 * " WHERE A.CONV_BRN_CD = C.BRN_CD     " +
			 * " AND A.CONV_AC_TYPE = C.AC_TYPE     " +
			 * " AND A.CONV_CUST_NO = C.CUST_NO     " +
			 * " AND A.CONV_RUN_NO = C.RUN_NO       " +
			 * " AND A.CONV_CHK_DIGT = C.CHK_DIGT   " +
			 * " AND C.CND_CD = D.CND_CD            " +
			 * " AND A.CONV_BRN_CD = E.BRN_CD       " +
			 * " AND A.CONV_AC_TYPE = E.AC_TYPE     " +
			 * " AND A.CONV_CUST_NO = E.CUST_NO     " +
			 * " AND A.CONV_RUN_NO = E.RUN_NO       " +
			 * " AND A.CONV_CHK_DIGT = E.CHK_DIGT   " +
			 * " AND E.CND_CD = C.CND_CD            " +
			 * " AND A.C2I_STATUS = 'N'             " + " AND C.CND_CD = 13           " +
			 * " AND C.BRN_CD = " +Conventional_Brn+" " + " AND A.OPTION = 1  " +
			 * "AND C.CUST_NO " + "NOT IN (SELECT CUST_NO FROM ACC_COND_TL D " +
			 * "WHERE D.BRN_CD = A.CONV_BRN_CD AND D.AC_TYPE = A.CONV_AC_TYPE " +
			 * "AND D.CUST_NO = A.CONV_CUST_NO AND D.RUN_NO = A.CONV_RUN_NO " +
			 * "AND D.CHK_DIGT = A.CONV_CHK_DIGT AND D.CND_CD IN (16))) " ;
			 * 
			 * 
			 * System.out.println("StrDel : "+ StrDel); lcl_stmt_1.executeUpdate(StrDel);
			 * 
			 */

			String strDel = "DELETE FROM ACC_COND_TL E WHERE (E.BRN_CD, E.AC_TYPE, E.CUST_NO, E.RUN_NO, E.CHK_DIGT, E.CND_CD) IN ( "
					+ " SELECT A.CONV_BRN_CD, A.CONV_AC_TYPE, A.CONV_CUST_NO, A.CONV_RUN_NO, A.CONV_CHK_DIGT, C.CND_CD "
					+ " FROM C2I_BRANCH_MAP_CUST_TL A, ACC_COND_TL C, CONDTNTL D " + " WHERE A.CONV_BRN_CD = C.BRN_CD "
					+ " AND A.CONV_AC_TYPE = C.AC_TYPE " + " AND A.CONV_CUST_NO = C.CUST_NO "
					+ " AND A.CONV_RUN_NO = C.RUN_NO " + " AND A.CONV_CHK_DIGT = C.CHK_DIGT "
					+ " AND C.CND_CD = D.CND_CD " + " AND A.CONV_BRN_CD = E.BRN_CD "
					+ " AND A.CONV_AC_TYPE = E.AC_TYPE " + " AND A.CONV_CUST_NO = E.CUST_NO "
					+ " AND A.CONV_RUN_NO = E.RUN_NO " + " AND A.CONV_CHK_DIGT = E.CHK_DIGT "
					+ " AND E.CND_CD = C.CND_CD " + " AND A.C2I_STATUS = 'N' " + " AND C.CND_CD = 13 "
					+ " AND C.BRN_CD = ? " // Parameterized placeholder
					+ " AND A.OPTION = 1 " + " AND C.CUST_NO NOT IN ( " + "   SELECT D2.CUST_NO FROM ACC_COND_TL D2 "
					+ "   WHERE D2.BRN_CD = A.CONV_BRN_CD AND D2.AC_TYPE = A.CONV_AC_TYPE AND D2.CUST_NO = A.CONV_CUST_NO "
					+ "   AND D2.RUN_NO = A.CONV_RUN_NO AND D2.CHK_DIGT = A.CONV_CHK_DIGT AND D2.CND_CD IN (16)" + " )"
					+ ")";

			System.out.println("Executing parameterized account condition batch deletion.");

			// Use try-with-resources to manage statement lifetime automatically
			try (PreparedStatement pstmtDel = gls_cls.cls_conn.prepareStatement(strDel)) {

				// Bind the branch parameter safely (Use setInt if your column schema is
				// numeric)
				pstmtDel.setString(1, this.Conventional_Brn);

				pstmtDel.executeUpdate();

			} catch (SQLException e) {
				e.printStackTrace();
			}

			return true;
		}

		catch (Exception ex) {
			System.out.println("Error in DormancyRemoval()");
			ex.printStackTrace();
			return false;
		}
	}

	protected void handle_btnPr_actionPerformed(ActionEvent arg0) {
		try {
			this.gls_cls.cls_conn = getConnection();
			/*
			 * ResultSet lcl_rs = null; ResultSet lcl_rs1 = null; Statement lcl_stmt =
			 * this.gls_cls.cls_conn.createStatement();
			 */
			boolean res = false;

			this.file_name = (this.folder_name + "C2IIMPPROCESSACC.wri");

			res = Process(this.file_name);

			System.out.println("Process(this.file_name) --> Returned : " + res);

			if (res) {
				res = DormancyRemoval();
			}

			System.out.println("DormancyRemoval() --> Returned : " + res);

			if (res) {
				this.btnOk.setEnabled(false);
				this.btnProcess.setEnabled(false);
				this.gls_cls.cls_conn.setAutoCommit(true);
				new MsgBox("Process Executed Successfully.");
				this.btnReport.setEnabled(true);
			} else {
				this.gls_cls.cls_conn.rollback();
				new MsgBox("Process Failed.");
			}

		} catch (Exception e) {
			e.printStackTrace();
			try {
				this.gls_cls.cls_conn.rollback();
			} catch (Exception e2) {
				JOptionPane.showMessageDialog(null, e.getMessage().toString());
			}
		}
	}

	public static boolean isStringNotNullNorEmpty(String string) {
		if ((string != null) && (string.trim().length() > 0)
				&& (!string.replace("-", "").replace("/", "").replace(" ", "").trim().equals(""))) {
			return (string != null) && (string.trim().length() > 0);
		}

		return false;
	}

	public String replace(String param) {
		String result = "";
		String search = "'";
		String sub = "''";
		String front = "";
		String rear = "";
		rear = param;
		if ((param != null) && (param != "")) {
			while (rear.indexOf(search) != -1) {
				int i = rear.indexOf(search);
				front = rear.substring(0, i);
				front = front + sub;
				rear = rear.substring(i + 1, rear.length());

				result = result + front;
			}

			result = result + rear;
			return result.trim();
		}

		return param;
	}

	public String Exception(String brnc_d) {
		this.folder_name = "c:\\print\\C2i_Error\\";
		File lcl_file = new File(this.folder_name);
		if (!lcl_file.exists()) {
			lcl_file.mkdirs();
		}

		this.folder_name = ("c:\\print\\C2i_Error\\" + brnc_d + "\\");
		File lcl_file1 = new File(this.folder_name);
		if (!lcl_file1.exists()) {
			lcl_file1.mkdirs();
		}
		return this.folder_name;
	}

	/*
	 * private int get_Acc_Typ(Connection conn, int cls_ac_type) throws Exception {
	 * String brncd = this.txt_conv.getText(); Statement lcl_stmt1 =
	 * this.gls_cls.cls_conn.createStatement(); Statement lcl_upd =
	 * this.gls_cls.cls_conn.createStatement();
	 * 
	 * int isl_ac_type = 0;
	 * 
	 * ResultSet resultSet = lcl_stmt1
	 * .executeQuery("select ISLM_AC_TYPE from C2I_ACTYP_MAP_TL where CONV_AC_TYPE = "
	 * + cls_ac_type);
	 * 
	 * if (resultSet.next()) { isl_ac_type = resultSet.getInt("ISLM_AC_TYPE"); }
	 * else { JOptionPane.showMessageDialog(null,
	 * "No Mapping Found Against Product  " + cls_ac_type); } return isl_ac_type; }
	 */

	protected void handle_btnReport_actionPerformed(ActionEvent arg0) throws Exception {
		int OFL_STS = 0;
		String query = "SELECT OFL_STS FROM APP_CTL_TL WHERE BRN_CD = ?";

		// Try-with-resources handles the automatic closure of database structures
		// safely
		try (PreparedStatement lcl_pstmt_CHK = this.gls_cls.cls_conn.prepareStatement(query)) {

			// Pass the branch code securely to eliminate SQL injection risks
			lcl_pstmt_CHK.setString(1, txt_conv.getText().trim());

			try (ResultSet resultSet = lcl_pstmt_CHK.executeQuery()) {
				if (resultSet.next()) {
					OFL_STS = resultSet.getInt("OFL_STS");
				}
			}

			// Determine the Branch Status label based on the fetched database flag
			String BRN_STS = "";
			if (OFL_STS == 1) {
				BRN_STS = "SOD";
			} else if (OFL_STS == 2) {
				BRN_STS = "CLOSE ONLINE";
			} else if (OFL_STS == 0) {
				BRN_STS = "EOD";
			}

			// Execute downstream report parsing and update UI states accordingly
			if (Rpt(this.gls_cls.cls_conn)) {
				if (OFL_STS != 0) {
					new MsgBox("Now, Execute EOD Of Conventional Branch : " + txt_conv.getText() + " \nBranch Status - "
							+ txt_conv.getText() + " : " + BRN_STS);

					this.btnNewButton.setEnabled(true);
					this.dispose();
					return; // Gracefully terminate execution since the frame is disposed
				}
				this.btnNewButton.setEnabled(true);
				this.btnReport.setEnabled(false);
				this.button.setEnabled(false);
			} else {
				new MsgBox("Error In Reports Fetch.");
				this.btnNewButton.setEnabled(false);
				this.btnReport.setEnabled(true);
			}

		} catch (Exception ex) {
			ex.printStackTrace();
		}
	}

	/*
	 * protected void handle_btnReport_actionPerformed(ActionEvent arg0) throws
	 * Exception { try {
	 * 
	 * int OFL_STS = 0;
	 * 
	 * Statement lcl_stmt_CHK = this.gls_cls.cls_conn.createStatement();
	 * 
	 * ResultSet resultSet = lcl_stmt_CHK
	 * .executeQuery("SELECT OFL_STS FROM APP_CTL_TL WHERE BRN_CD  = " +
	 * txt_conv.getText() + " "); if (resultSet.next()) { OFL_STS =
	 * resultSet.getInt("OFL_STS"); }
	 * 
	 * String BRN_STS = ""; if (OFL_STS == 1) { BRN_STS = "SOD"; } else if (OFL_STS
	 * == 2) { BRN_STS = "CLOSE ONLINE"; } else if (OFL_STS == 0) { BRN_STS = "EOD";
	 * }
	 * 
	 * if (Rpt(this.gls_cls.cls_conn)) { if (OFL_STS != 0) { new
	 * MsgBox("Now, Execute EOD Of Conventional Branch : " + txt_conv.getText() +
	 * " \nBranch Status - " + txt_conv.getText() + " : " + BRN_STS);
	 * 
	 * this.btnNewButton.setEnabled(true); this.dispose(); }
	 * this.btnNewButton.setEnabled(true); this.btnReport.setEnabled(false);
	 * this.button.setEnabled(false); } else { new
	 * MsgBox("Error In Reports Fetch."); this.btnNewButton.setEnabled(false);
	 * this.btnReport.setEnabled(true); }
	 * 
	 * } catch(Exception ex) { ex.printStackTrace(); } }
	 */

	protected void handle_BtnFetch_1_actionPerformed(ActionEvent arg0) throws Exception {
		if (!Fetch(this.gls_cls.cls_conn))
			;
	}

	private String getQuery(String conv_brn, String patchName, Connection cls_conn, FileOutputStream errFout)
			throws Exception {
		String query = "";
		String srvName = "";
		String sql = "SELECT QUERY FROM C2I_REPORTS_SETUP_TL WHERE PATCH_NAME = ?";

		// Try-with-resources handles the cleanup of PreparedStatement and ResultSet
		// automatically
		try (PreparedStatement pstmt = cls_conn.prepareStatement(sql)) {

			// Securely bind the parameter to prevent SQL injection and use cache plans
			pstmt.setString(1, patchName);

			try (ResultSet rs = pstmt.executeQuery()) {
				if (rs.next()) {
					query = rs.getString("QUERY");
				}
			}

			// Apply text replacements if a valid query template was retrieved
			if (query != null && !query.isEmpty()) {
				if (query.contains("@SRVNAME")) {
					srvName = setupClass.getServerNick(gls_cls.cls_conn, "BOX3");
					query = query.replace("@SRVNAME", srvName);
				}

				query = query.replace("@conv_brn", conv_brn);
				query = query.replace("@hub_brn", txt_HUB.getText());
			}

			return query;

		} catch (SQLException e) {
			try {
				setupClass.doWrite("Error in getQuery(): " + e, errFout);
			} catch (IOException e1) {
				e1.printStackTrace();
				new MsgBox("Error in getQuery(): " + e1.getMessage());
			}
			throw new Exception(e); // Passing 'e' preserves the root cause stack trace
		}
	}

	/*
	 * private String getQuery(String conv_brn, String patchName, Statement
	 * statement, FileOutputStream errFout) throws Exception { ResultSet rs = null;
	 * String query = ""; String srvName = ""; try { rs = statement
	 * .executeQuery("SELECT QUERY FROM C2I_REPORTS_SETUP_TL WHERE PATCH_NAME = '" +
	 * patchName + "'"); if (rs.next()) { query = rs.getString("QUERY"); }
	 * 
	 * if (query.contains("@SRVNAME")) { srvName =
	 * setupClass.getServerNick(gls_cls.cls_conn, "BOX3"); query =
	 * query.replace("@SRVNAME", srvName); }
	 * 
	 * query = query.replace("@conv_brn", conv_brn); query =
	 * query.replace("@hub_brn", txt_HUB.getText());
	 * 
	 * return query;
	 * 
	 * } catch (SQLException e) { try { setupClass.doWrite("Error in getQuery(): " +
	 * e, errFout); } catch (IOException e1) { e1.printStackTrace(); new
	 * MsgBox("Error in getQuery(): " + e1.getMessage()); } throw new Exception(); }
	 * }
	 */

	private void generateReportForCAMS(FileOutputStream errFout, Connection cls_conn, String brnCode) {
		String patchName = "C2IIMPPROCESSRPT";
		String targetReportPatchName = "RPTCAMS";

		// 1. Clean up resources automatically using try-with-resources
		try {
			// Fetch the customized query string using the connection signature
			String selQuery = getQuery(brnCode, targetReportPatchName, cls_conn, errFout);

			if (selQuery == null || selQuery.trim().isEmpty()) {
				new MsgBox("Query not Found");
				return;
			}

			String filePath = setupClass.getReportDirectoryPath(brnCode, "report", "C2I_CAMS_REPORT", "csv");
			System.out.println("CAMS Qry : " + selQuery);

			// Pre-compile the update statement to eliminate string concatenation
			// vulnerabilities
			String updateSql = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL "
					+ "SET STATUS = 'Y', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME "
					+ "WHERE PATCH_NAME = ? AND conv_brn_cd = ?";

			// Manage files, dynamic execution templates, and loops safely inside their own
			// context block
			try (FileOutputStream optRpt = new FileOutputStream(filePath, false);
					PreparedStatement pstmtSelect = cls_conn.prepareStatement(selQuery);
					ResultSet rs = pstmtSelect.executeQuery();
					PreparedStatement pstmtUpdate = cls_conn.prepareStatement(updateSql)) {

				// Write CSV Header row
				optRpt.write(
						("BRN_CD, OLD_ACC, NEW_ACC, OLD_IBAN, NEW_IBAN, CNIC, DESCRIPTION, AC_TYPE_DESC\n").getBytes());

				// Process results and write records
				while (rs.next()) {
					String oldAcc = rs.getString("OLD_ACC") + "\t";
					String newAcc = rs.getString("NEW_ACC") + "\t";
					String oldIban = rs.getString("OLD_IBAN") + "\t";
					String newIban = rs.getString("NEW_IBAN") + "\t";
					String cnic = rs.getString("CNIC") + "\t";

					String line = rs.getString("BRN_CD") + "," + oldAcc + "," + newAcc + "," + oldIban + "," + newIban
							+ "," + cnic + "," + rs.getString("DESCRIPTION").trim() + ","
							+ rs.getString("AC_TYPE_DESC").trim() + "\n";

					optRpt.write(line.getBytes());
				}

				// Flush out stream before closing UI operations
				optRpt.flush();
				this.btnFlagR = true;
				JOptionPane.showMessageDialog(null, "Report Generated for CAMS Info");

				// Execute the secure, parameterized status update statement
				pstmtUpdate.setString(1, patchName);
				pstmtUpdate.setString(2, brnCode); // Using setString; change to setInt if your DB schema requires
													// numeric types
				pstmtUpdate.executeUpdate();

			} catch (SQLException e) {
				// Perform explicit transaction safe rollbacks if a query operations fail
				// mid-execution
				cls_conn.rollback();
				this.btnFlagR = false;
				setupClass.doWrite("Error in generateReportForCAMS() during DB/IO processing: " + e, errFout);
			}

		} catch (Exception e) {
			this.btnFlagR = false;
			try {
				setupClass.doWrite("Error in generateReportForCAMS() structure root: " + e, errFout);
				e.printStackTrace();
			} catch (IOException e1) {
				new MsgBox("Error in generateReportForCAMS(): " + e1.getMessage());
				e1.printStackTrace();
			}
		}
	}

	/*
	 * private void generateReportForCAMS(FileOutputStream errFout, Statement
	 * statement, String brnCode) { try { String selQuery = null; FileOutputStream
	 * optRpt = null; String filePath = ""; Statement lcl_stmt9 =
	 * this.gls_cls.cls_conn.createStatement(); String patchName =
	 * "C2IIMPPROCESSRPT";
	 * 
	 * ResultSet rs = null; try {
	 * 
	 * // patchName = "RPTCAMS";
	 * 
	 * selQuery = getQuery(brnCode, "RPTCAMS", statement, errFout); if
	 * (selQuery.equals("")) { new MsgBox("Query not Found"); // this.Success =
	 * false; return; }
	 * 
	 * filePath = setupClass.getReportDirectoryPath(brnCode, "report",
	 * "C2I_CAMS_REPORT", "csv"); optRpt = new FileOutputStream(filePath, false);
	 * optRpt.write(
	 * ("BRN_CD, OLD_ACC, NEW_ACC, OLD_IBAN, NEW_IBAN, CNIC, DESCRIPTION, AC_TYPE_DESC"
	 * + "\n") .getBytes());
	 * 
	 * System.out.println("CAMS Qry : " + selQuery);
	 * 
	 * rs = statement.executeQuery(selQuery);
	 * 
	 * while (rs.next()) { // Appending \t makes Excel treat it as text without
	 * adding visible symbols String oldAcc = rs.getString("OLD_ACC") + "\t"; String
	 * newAcc = rs.getString("NEW_ACC") + "\t"; String oldIban =
	 * rs.getString("OLD_IBAN") + "\t"; String newIban = rs.getString("NEW_IBAN") +
	 * "\t"; String cnic = rs.getString("CNIC") + "\t";
	 * 
	 * optRpt.write((rs.getString("BRN_CD") + "," + oldAcc + "," + newAcc + "," +
	 * oldIban + "," + newIban + "," + cnic + "," +
	 * rs.getString("DESCRIPTION").trim() + "," +
	 * rs.getString("AC_TYPE_DESC").trim() + "\n").getBytes()); }
	 * 
	 * optRpt.close();
	 * 
	 * this.btnFlagR = true;
	 * 
	 * JOptionPane.showMessageDialog(null, "Report Generated for CAMS Info");
	 * lcl_stmt9.executeUpdate(
	 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
	 * + patchName + "' and conv_brn_cd = " + brnCode);
	 * 
	 * } catch (SQLException e) { statement.getConnection().rollback();
	 * this.btnFlagR = false; optRpt.close();
	 * setupClass.doWrite("Error in generateReportForCAMS():" + e, errFout); return;
	 * } } catch (Exception e) { try { this.btnFlagR = false;
	 * setupClass.doWrite("Error in generateReportForCAMS():" + e, errFout);
	 * e.printStackTrace(); } catch (IOException e1) { this.btnFlagR = false; new
	 * MsgBox("Error in generateReportForCAMS():" + e1.getMessage());
	 * e1.printStackTrace(); } } }
	 */

	private boolean Rpt(Connection conn) throws Exception {

		FileOutputStream fout_details = null;

		txt_conv.setText(cls_format_class.lPad(String.valueOf(txt_conv.getText().toString()), 4, "0"));

		String brnCode = this.txt_conv.getText();

		brnCode = cls_format_class.lPad(String.valueOf(brnCode), 4, "0");

		this.gls_cls.cls_conn = getConnection();
		// Statement statement = this.gls_cls.cls_conn.createStatement();
		String folder_path = getReportDirectoryPath(brnCode, "error", "reportGeneration");

		btnFlagR = generateAccountsReport(folder_path, gls_cls.cls_conn, brnCode, conn);

		if (btnFlagR) {
			file_name = setupClass.getDirectoryPath(brnCode, "error", "reportGeneration");
			fout_details = new FileOutputStream(file_name, false);

			generateReportForCAMS(fout_details, gls_cls.cls_conn, brnCode);

			// btnFlagR = generateCamsReport(folder_path, statement, brnCode, conn);
		}

		// btnFlagR = true;

		return btnFlagR;
	}

	/*
	 * private boolean Rpt(Connection conn) throws Exception { boolean btnFlagR =
	 * false; String brnCode = this.txt_conv.getText(); this.gls_cls.cls_conn =
	 * getConnection(); Statement statement =
	 * this.gls_cls.cls_conn.createStatement(); String folder_path =
	 * getReportDirectoryPath(brnCode, "error", "reportGeneration");
	 * 
	 * btnFlagR = generateAccountsReport(folder_path, statement, brnCode, conn);
	 * 
	 * if(btnFlagR) { btnFlagR = generateCamsReport(folder_path, statement, brnCode,
	 * conn); }
	 * 
	 * //btnFlagR = true;
	 * 
	 * return btnFlagR; }
	 */

	private boolean Fetch(Connection conn) throws Exception {
		boolean btnFlag = false;
		this.gls_cls.cls_conn = getConnection();

		if (this.txt_conv.getText().isEmpty()) {
			JOptionPane.showMessageDialog(null, "INSERT BRANCH CODE");
		} else {
			String brncd = this.txt_conv.getText().trim();
			String query = "SELECT LEFT(DIGITS(ISL_BRN_CD), 4) AS ISL_BRN_CD, "
					+ "LEFT(DIGITS(HUB_BRN_CD), 4) AS HUB_BRN_CD, " + "LEFT(DIGITS(NEARBY_BRN_CD), 4) AS NEARBY_BRN_CD "
					+ "FROM C2I_BRANCH_MAP_TL WHERE CONV_BRN_CD = ?";

			// Try-with-resources handles the automatic closure of PreparedStatement and
			// ResultSet safely
			try (PreparedStatement lcl_pstmt1 = this.gls_cls.cls_conn.prepareStatement(query)) {

				// Securely bind the parameter to prevent SQL injection and use cache plans
				lcl_pstmt1.setString(1, brncd);

				try (ResultSet resultSet = lcl_pstmt1.executeQuery()) {
					if (resultSet.next()) {
						this.txt_ISL.setText(resultSet.getString("ISL_BRN_CD"));
						this.txt_HUB.setText(resultSet.getString("HUB_BRN_CD"));
						btnFlag = true;
						this.btnOk.setEnabled(true);
						this.btnProcess.setEnabled(true);
					} else {
						btnFlag = false;
					}
				}
			}
			return btnFlag;
		}
		return btnFlag;
	}

	/*
	 * private boolean Fetch(Connection conn) throws Exception { boolean btnFlag =
	 * false; this.gls_cls.cls_conn = getConnection(); if
	 * (this.txt_conv.getText().isEmpty()) { JOptionPane.showMessageDialog(null,
	 * "INSERT BRANCH CODE"); } else { String brncd = this.txt_conv.getText();
	 * Statement lcl_stmt1 = this.gls_cls.cls_conn.createStatement(); ResultSet
	 * resultSet = lcl_stmt1.executeQuery(
	 * "SELECT LEFT(DIGITS(ISL_BRN_CD),4) AS ISL_BRN_CD , LEFT(DIGITS(HUB_BRN_CD),4) AS HUB_BRN_CD , LEFT(DIGITS(NEARBY_BRN_CD),4) AS NEARBY_BRN_CD  FROM C2I_BRANCH_MAP_TL WHERE CONV_BRN_CD = "
	 * + brncd); if (resultSet.next()) {
	 * this.txt_ISL.setText(resultSet.getString("ISL_BRN_CD"));
	 * this.txt_HUB.setText(resultSet.getString("HUB_BRN_CD")); btnFlag = true;
	 * this.btnOk.setEnabled(true); this.btnProcess.setEnabled(true); } else {
	 * btnFlag = false; } return btnFlag; } return btnFlag; }
	 */

	/*
	 * private boolean Check(Connection conn) throws Exception { boolean btnFlag =
	 * false; this.gls_cls.cls_conn = getConnection(); if
	 * (this.txt_conv.getText().isEmpty()) { JOptionPane.showMessageDialog(null,
	 * "INSERT BRANCH CODE"); } else { String brncd = this.txt_conv.getText();
	 * Statement lcl_stmt1 = this.gls_cls.cls_conn.createStatement(); ResultSet
	 * resultSet = lcl_stmt1.executeQuery(
	 * "select 1 from C2I_BRANCH_MAP_SEQUENCE_TL where STATUS = 'Y' and PATCH_NAME = 'C2IIMPPROCESSACC' and CONV_BRN_CD = "
	 * + brncd); if (resultSet.next()) { this.btnOk.setEnabled(false); btnFlag =
	 * true; } else { btnFlag = false; }
	 * 
	 * return btnFlag; } return btnFlag; }
	 */

	private boolean Check(Connection conn) throws Exception {
		boolean btnFlag = false;
		this.gls_cls.cls_conn = getConnection();

		if (this.txt_conv.getText().isEmpty()) {
			JOptionPane.showMessageDialog(null, "INSERT BRANCH CODE");
		} else {
			String brncd = this.txt_conv.getText().trim();
			String query = "SELECT 1 FROM C2I_BRANCH_MAP_SEQUENCE_TL "
					+ "WHERE STATUS = 'Y' AND PATCH_NAME = 'C2IIMPPROCESSACC' AND CONV_BRN_CD = ?";

			// Try-with-resources handles the automatic closure of PreparedStatement and
			// ResultSet safely
			try (PreparedStatement lcl_pstmt1 = this.gls_cls.cls_conn.prepareStatement(query)) {

				// Securely bind the parameter to prevent SQL injection and reuse the execution
				// plan
				lcl_pstmt1.setString(1, brncd);

				try (ResultSet resultSet = lcl_pstmt1.executeQuery()) {
					if (resultSet.next()) {
						this.btnOk.setEnabled(false);
						btnFlag = true;
					} else {
						btnFlag = false;
					}
				}
			}
			return btnFlag;
		}
		return btnFlag;
	}

	private boolean validate(Connection conn) throws Exception {
		String brncd = this.txt_conv.getText().trim();
		String query = "SELECT 1 FROM C2I_BRANCH_MAP_TL WHERE conv_brn_cd = ?";

		// Try-with-resources auto-closes the PreparedStatement and ResultSet in the
		// correct order
		try (PreparedStatement lcl_pstmt1 = this.gls_cls.cls_conn.prepareStatement(query)) {

			// Securely bind the parameter to prevent SQL injection and enable plan caching
			lcl_pstmt1.setString(1, brncd);

			try (ResultSet resultSet = lcl_pstmt1.executeQuery()) {
				return resultSet.next();
			}
		}
	}

	/*
	 * private boolean validate(Connection conn) throws Exception { String brncd =
	 * this.txt_conv.getText(); Statement lcl_stmt1 =
	 * this.gls_cls.cls_conn.createStatement(); ResultSet resultSet = lcl_stmt1
	 * .executeQuery("select 1 from C2I_BRANCH_MAP_TL where conv_brn_cd = " +
	 * brncd);
	 * 
	 * return resultSet.next(); }
	 */

	/*
	 * private boolean validateVisualBrn(Connection conn) throws Exception { String
	 * brncd = this.txt_conv.getText();
	 * 
	 * Statement lcl_stmt1 = this.gls_cls.cls_conn.createStatement();
	 * 
	 * ResultSet resultSet =
	 * lcl_stmt1.executeQuery("select 1 from C2I_BRANCH_MAP_TL where HUB_BRN_CD = "
	 * + brncd);
	 * 
	 * return resultSet.next(); }
	 */

	private boolean validateVisualBrn(Connection conn) throws Exception {
		// Sanitize input to handle accidental trailing/leading spaces from the UI text
		// field
		String brncd = this.txt_conv.getText().trim();
		String query = "SELECT 1 FROM C2I_BRANCH_MAP_TL WHERE HUB_BRN_CD = ?";

		// Automated try-with-resources clean closures on exit or error
		try (PreparedStatement pstmt = this.gls_cls.cls_conn.prepareStatement(query)) {

			// Safely bind the branch code string parameter
			pstmt.setString(1, brncd);

			try (ResultSet resultSet = pstmt.executeQuery()) {
				return resultSet.next();
			}
		}
	}

//	private boolean generateCamsReport(String folder_path, Statement statement, String brnCode, Connection conn) 
//	{
//		try {
//			String selQuery = null;
//
//			FileOutputStream accountsFout = null;
//			String filePath = getReportDirectoryPath(brnCode, "report", "C2I_CAMS_REPORT");
//			ResultSet rs = null;
//			try {
//				accountsFout = new FileOutputStream(filePath, false);
//				accountsFout.write((getCamsHeaders() + "\n").getBytes());
//
//				Statement lcl_stmt9 = this.gls_cls.cls_conn.createStatement();
//				String patchName = "C2IIMPPROCESSRPT";
//				
//				/*
//				selQuery = getCamsQuery(brnCode);
//				rs = statement.executeQuery(selQuery);
//				*/
//				
//				
//				
//				// 1. Get the static SQL query template containing a '?' placeholder
//				selQuery = getCamsQuery(brnCode); 
//
//				System.out.println("Executing parameterized CAMS selection query.");
//
//				// 2. Prepare, bind, and execute inside auto-closing resource blocks
//				PreparedStatement pstmt = gls_cls.cls_conn.prepareStatement(selQuery);
//				    
//				    // Bind the branch code variable safely (assumed String, use setInt if numeric)
//				    //pstmt.setString(1, brnCode);
//				    
//				    rs = pstmt.executeQuery();
//				
//				while (rs.next()) {
//										
//					accountsFout.write((rs.getString("BRN_CD") + ","
//							+ rs.getString("OLD_ACC") + ","
//							+ rs.getString("NEW_ACC") + ","
//							+ rs.getString("OLD_IBAN") + ","
//							+ rs.getString("NEW_IBAN") + ","
//							+ rs.getString("CNIC") + ","
//							+ rs.getString("DESCRIPTION") + ", "
//						    + rs.getString("AC_TYPE_DESC") + " "
//							+ "\n").getBytes());
//				}
//
//				accountsFout.close();
//
//				JOptionPane.showMessageDialog(null,
//						"Report Generated for CAMS Info");
//				lcl_stmt9
//				.executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
//						+ patchName + "' and conv_brn_cd = " + brnCode);
//
//				return true;
//
//			} 
//			catch (SQLException e) 
//			{
//				statement.getConnection().rollback();
//				accountsFout.close();
//				JOptionPane.showMessageDialog(null,
//						"Error in generateCamsReport():" + e.getMessage());
//				return false;				
//			}
//			
//			
//			
//		} catch (Exception e) {
//			JOptionPane.showMessageDialog(null, "generateCamsReport(): "
//					+ e.getMessage());
//			e.printStackTrace();
//			return false;
//		}
//	}

	private boolean generateAccountsReport(String folder_path, Connection cls_conn, String brnCode, Connection conn) {
		try {
			String selQuery = null;

			FileOutputStream accountsFout = null;
			String filePath = getReportDirectoryPath(brnCode, "report", "C2IIMPPROCESSRPT");
			ResultSet rs = null;
			try {
				accountsFout = new FileOutputStream(filePath, false);
				accountsFout.write((getAccountsHeaders() + "\n").getBytes());

				// Statement lcl_stmt9 = this.gls_cls.cls_conn.createStatement();
				String patchName = "C2IIMPPROCESSRPT";

				/*
				 * selQuery = getAccountsQuery(brnCode); rs = statement.executeQuery(selQuery);
				 */

				// 1. Retrieve the static SQL template containing the '?' placeholder
				selQuery = getAccountsQuery(brnCode);

				System.out.println("Executing parameterized Accounts extraction query.");

				// 2. Prepare, bind parameters, and safely execute inside try-with-resources
				// blocks
				PreparedStatement pstmt = cls_conn.prepareStatement(selQuery);

				// Bind the branch code parameter securely (Change to setInt if your schema is
				// numeric)
				// pstmt.setString(1, brnCode);

				rs = pstmt.executeQuery();

				while (rs.next()) {
					accountsFout.write((rs.getString("CONV_BRN_CD") + "," + rs.getString("CONV_AC_TYPE") + ","
							+ rs.getString("CONV_CUST_NO") + "," + rs.getString("CONV_RUN_NO") + ","
							+ rs.getString("CONV_CHK_DIGT") + "," + rs.getString("CONV_IBAN") + ","
							+ rs.getString("OPTION") + "," + rs.getString("ISL_BRN_CD") + ","
							+ rs.getString("ISL_AC_TYPE") + "," + rs.getString("ISL_CUST_NO") + ","
							+ rs.getString("ISL_RUN_NO") + "," + rs.getString("ISL_CHK_DIGT") + ","
							+ rs.getString("ISL_IBAN") + "," + rs.getString("HUB_BRN_CD") + ","
							+ rs.getString("HUB_AC_TYPE") + "," + rs.getString("HUB_CUST_NO") + ","
							+ rs.getString("HUB_RUN_NO") + "," + rs.getString("HUB_CHK_DIGT") + ","
							+ rs.getString("HUB_IBAN") + "\n").getBytes());
				}

				accountsFout.close();

				JOptionPane.showMessageDialog(null, "Report Generated for Accounts Info");

				// lcl_stmt9.executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y',
				// ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME =
				// '"+ patchName + "' and conv_brn_cd = " + brnCode);

				return true;

			} catch (SQLException e) {
				cls_conn.rollback();
				accountsFout.close();
				JOptionPane.showMessageDialog(null, "Error in generateAccountsReport():" + e.getMessage());
				return false;
			}

		} catch (Exception e) {
			JOptionPane.showMessageDialog(null, "generateAccountsReport(): " + e.getMessage());
			e.printStackTrace();
			return false;
		}
	}

	private String getAccountsHeaders() {
		return "CONV_BRN_CD ,CONV_AC_TYPE,CONV_CUST_NO ,CONV_RUN_NO ,CONV_CHK_DIGT, CONV_IBAN,OPTION ,ISL_BRN_CD ,ISL_AC_TYPE ,ISL_CUST_NO ,ISL_RUN_NO,ISL_CHK_DIGT,ISL_IBAN ,HUB_BRN_CD ,HUB_AC_TYPE ,HUB_CUST_NO ,HUB_RUN_NO ,HUB_CHK_DIGT ,HUB_IBAN";
	}

	private String getAccountsQuery(String brnCode) {
		return "SELECT CONV_BRN_CD, CONV_AC_TYPE,CONV_CUST_NO,CONV_RUN_NO,CONV_CHK_DIGT,CONV_IBAN ,OPTION ,value(varchar(ISL_BRN_CD),'') AS ISL_BRN_CD ,value(varchar(ISL_AC_TYPE),'') AS ISL_AC_TYPE , value(varchar(ISL_CUST_NO),'') as ISL_CUST_NO, value(varchar(ISL_RUN_NO),'') AS ISL_RUN_NO,value(varchar(ISL_CHK_DIGT),'') AS ISL_CHK_DIGT,value(ISL_IBAN ,'') AS ISL_IBAN,value(varchar(HUB_BRN_CD),'') AS HUB_BRN_CD ,value(varchar(HUB_AC_TYPE),'') AS HUB_AC_TYPE , value(varchar(HUB_CUST_NO),'') AS HUB_CUST_NO, value(varchar(HUB_RUN_NO),'') AS HUB_RUN_NO,value(varchar(HUB_CHK_DIGT),'') AS HUB_CHK_DIGT,value(HUB_IBAN ,'') AS HUB_IBAN FROM C2I_BRANCH_MAP_CUST_TL WHERE CONV_BRN_CD = "
				+ brnCode + "  AND C2I_STATUS = 'N' ORDER BY CONV_CUST_NO";
	}

	private String getCamsHeaders() {
		return "BRN_CD, OLD_ACC, NEW_ACC, OLD_IBAN, NEW_IBAN, CNIC, DESCRIPTION, AC_TYPE_DESC";
	}

	private String getCamsQuery(String brnCode) {

		String StrCams = " SELECT DISTINCT Y.BRN_CD, Y.OLD_ACC, Y.NEW_ACC, Y.OLD_IBAN, Y.NEW_IBAN, Y.CNIC, Y.DESCRIPTION, X.AC_DESC AS AC_TYPE_DESC "
				+ " FROM ACTYPTL X, ( "
				+ " SELECT LEFT(DIGITS(B.CONV_BRN_CD), 4) AS BRN_CD, LEFT(DIGITS(B.CONV_AC_TYPE), 4) AS AC_TYPE, "
				+ " LEFT(DIGITS(B.CONV_BRN_CD), 4)  || LEFT(DIGITS(B.CONV_AC_TYPE), 4) || LEFT(DIGITS(B.CONV_CUST_NO), 6) || LEFT(DIGITS(B.CONV_RUN_NO), 2) || LEFT(DIGITS(B.CONV_CHK_DIGT), 1) AS OLD_ACC, "
				+ " ( CASE WHEN B.OPTION = 1 THEN ( LEFT(DIGITS(B.ISL_BRN_CD), 4)  || LEFT(DIGITS(B.ISL_AC_TYPE), 4) || LEFT(DIGITS(B.ISL_CUST_NO), 6) || LEFT(DIGITS(B.ISL_RUN_NO), 2) || LEFT(DIGITS(B.ISL_CHK_DIGT), 1))   "
				+ " ELSE ( LEFT(DIGITS(B.HUB_BRN_CD), 4)  || LEFT(DIGITS(B.HUB_AC_TYPE), 4) || LEFT(DIGITS(B.HUB_CUST_NO), 6) || LEFT(DIGITS(B.HUB_RUN_NO), 2) || LEFT(DIGITS(B.HUB_CHK_DIGT), 1))  "
				+ " END )AS NEW_ACC, " + " VALUE(B.CONV_IBAN, '') AS OLD_IBAN, "
				+ " VALUE(( CASE WHEN B.OPTION = 1 THEN B.ISL_IBAN ELSE B.HUB_IBAN END), '') AS NEW_IBAN,  "
				+ " C.NEW_NIC_NO AS CNIC,  "
				+ " (CASE WHEN CAST(B.OPTION AS VARCHAR(30)) = '1' THEN 'ISLAMIC ACCOUNT : OPTION - 1' "
				+ " WHEN CAST(B.OPTION AS VARCHAR(30)) = '3' THEN 'VIRTUAL ACCOUNT : OPTION - 3' "
				+ " ELSE CAST(B.OPTION AS VARCHAR(30))  " + " END)  AS DESCRIPTION " + " FROM ( "
				+ " SELECT A.BRN_CD, A.AC_TYPE, A.CUST_NO, A.RUN_NO, A.CHK_DIGT FROM CM_ACC_LIM_TL A WHERE A.BRN_CD = "
				+ brnCode + "       "
				+ " UNION ALL                                                                                                              "
				+ " SELECT A.BRN_CD, A.AC_TYPE, A.CUST_NO, A.RUN_NO, A.CHK_DIGT FROM CM_ACC_SUB_LIM_TL A WHERE A.BRN_CD = "
				+ brnCode + "   "
				+ " ) A,                                                                                                                   "
				+ " C2I_BRANCH_MAP_CUST_TL B , ATL_CNIC_VW C,                                                                              "
				+ " (                                                                                                                      "
				+ " SELECT A.BRN_CD, A.AC_TYPE, A.CUST_NO, A.RUN_NO, A.CHK_DIGT FROM ACCOUNT_TL A  WHERE A.BRN_CD = "
				+ brnCode + "         "
				+ " UNION ALL                                                                                                              "
				+ " SELECT A.BRN_CD, A.AC_TYPE, A.CUST_NO, A.RUN_NO, A.CHK_DIGT FROM TERM_DEPO_AC_TL A WHERE A.BRN_CD = "
				+ brnCode + "     "
				+ " UNION ALL                                                                                                              "
				+ " SELECT A.BRN_CD, A.AC_TYPE, A.CUST_NO, A.RUN_NO, A.CHK_DIGT FROM TFIN_IMPEX_ACC_TL A WHERE A.BRN_CD = "
				+ brnCode + "	 " + " ) D                               " + " WHERE A.BRN_CD = " + brnCode + "   "
				+ " AND A.BRN_CD = B.CONV_BRN_CD      " + " AND A.CUST_NO = B.CONV_CUST_NO    "
				+ " AND B.C2I_STATUS = 'N'            " + " AND A.BRN_CD = C.BRN_CD           "
				+ " AND A.CUST_NO = C.CUST_NO         " + "                                   "
				+ " AND A.BRN_CD = D.BRN_CD           " + " AND A.CUST_NO = D.CUST_NO) Y      "
				+ " WHERE X.AC_TYPE = Y.AC_TYPE       ";

		System.out.println("StrCams : " + StrCams);

		return StrCams;
	}

	public void changeStatus(String conv_brn, String status, Connection connection, String patchName) throws Exception {
		String query = "UPDATE DB2ADMIN.C2I_BRANCH_MAP_SEQUENCE_TL "
				+ "SET STATUS = ?, ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME "
				+ "WHERE CONV_BRN_CD = ? AND PATCH_NAME = ?";

		// Try-with-resources handles the automatic closure of the PreparedStatement
		// safely
		try (PreparedStatement pstmt = connection.prepareStatement(query)) {

			// Securely bind parameters to prevent SQL injection and enable plan caching
			pstmt.setString(1, status);
			pstmt.setString(2, conv_brn != null ? conv_brn.trim() : "");
			pstmt.setString(3, patchName);

			pstmt.executeUpdate();

			// Return connection state to standard default behavior
			connection.setAutoCommit(true);

		} catch (SQLException e) {
			// Explicit fallback: roll back the uncommitted transaction block upon failure
			try {
				connection.rollback();
			} catch (SQLException rollbackEx) {
				rollbackEx.printStackTrace();
			}
			throw new Exception("Exception in changeStatus(): " + e.getMessage(), e);
		}
	}

	/*
	 * public void changeStatus(String conv_brn, String status, Connection
	 * connection, String patchName) throws Exception { Statement statement = null;
	 * try { statement = connection.createStatement(); statement.
	 * executeUpdate("UPDATE DB2ADMIN.C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = '" +
	 * status +
	 * "', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE CONV_BRN_CD = "
	 * + conv_brn + " AND PATCH_NAME = '" + patchName + "'");
	 * 
	 * connection.setAutoCommit(true); if (statement != null) statement.close(); }
	 * catch (SQLException e) { connection.rollback(); if (statement != null)
	 * statement.close(); throw new Exception("Exception in changeStatus(): " +
	 * e.getMessage()); } }
	 */

	public String getReportDirectoryPath(String brnCode, String folder, String filename) {
		String folder_path = "C:\\PRINT\\C2I\\";
		File lcl_file = null;
		lcl_file = new File(folder_path);
		if (!lcl_file.exists())
			lcl_file.mkdirs();
		folder_path = folder_path + brnCode + "\\";
		lcl_file = new File(folder_path);
		if (!lcl_file.exists())
			lcl_file.mkdirs();
		folder_path = folder_path + folder + "\\";
		lcl_file = new File(folder_path);
		if (!lcl_file.exists())
			lcl_file.mkdirs();

		if (!filename.isEmpty()) {
			folder_path = folder_path + filename + "_" + brnCode + ".csv";
		}

		return folder_path;
	}

	protected void handle_btnNewButton_actionPerformed(ActionEvent arg0) {
		dispose();
	}

	public boolean getQuery(XSSFSheet sheet, String tblName, Connection connection) {
		boolean Success = false;
		ArrayList<String> columnList = null;
		int rowCount = 0;
		boolean isError = false;
		String message = "";

		try {
			columnList = this.setupClass.getColumnsList(tblName, connection);

			// 1. Build the dynamic INSERT SQL structural template (outside the loop)
			StringBuilder insertSql = new StringBuilder("INSERT INTO ").append(tblName).append(" (");
			StringBuilder placeholders = new StringBuilder();

			for (int j = 0; j < columnList.size(); j++) {
				insertSql.append(columnList.get(j));
				placeholders.append("?");
				if (j < columnList.size() - 1) {
					insertSql.append(", ");
					placeholders.append(", ");
				}
			}
			insertSql.append(") VALUES (").append(placeholders).append(")");

			// 2. Build the dynamic SELECT duplicate verification structural template
			// (outside the loop)
			String stagingTableName = "C2I_BRANCH_MAP_CUST_TL_STAGING_" + txt_conv.getText().trim();
			String checkSql = "SELECT 1 FROM " + stagingTableName + " WHERE CONV_BRN_CD = ? "
					+ "AND CONV_AC_TYPE = ? AND CONV_CUST_NO = ? AND CONV_RUN_NO = ? AND CONV_CHK_DIGT = ?";

			rowCount = sheet.getLastRowNum();
			DataFormatter dataFormatter = new DataFormatter();

			// 3. Compile statements via try-with-resources to eliminate createStatement()
			// entirely
			connection.setAutoCommit(false);

			try (PreparedStatement pstmtInsert = connection.prepareStatement(insertSql.toString());
					PreparedStatement pstmtCheck = connection.prepareStatement(checkSql)) {

				for (int i = 1; i <= rowCount; i++) {
					Row valueRow = sheet.getRow(i);
					if (valueRow == null)
						continue;

					// Bind parameter markers one by one for the current row
					for (int j = 0; j < columnList.size(); j++) {
						Cell cell = valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK);
						String cellValue = dataFormatter.formatCellValue(cell);

						// Excel cell validations
						if (cell.getCellType() == 1) { // CellType.STRING
							if (cellValue.toUpperCase().equalsIgnoreCase("NULL")) {
								// pstmtInsert.setNull(j + 1, Types.VARCHAR);
								if (cellValue.toUpperCase().equalsIgnoreCase("NULL")) {
									pstmtInsert.setObject(j + 1, null); // Automatically maps to the column type
								} else {
									pstmtInsert.setString(j + 1, cellValue);
								}

							} else {
								pstmtInsert.setString(j + 1, cellValue);
							}
						} else if (cell.getCellType() == 3) { // CellType.BLANK
							if (j != 5 && j != 7) {
								connection.rollback();
								isError = true;
								message = "Row-" + i + ": Empty Field(s) found in the Excel File";
								break;
							}
							// pstmtInsert.setNull(j + 1, Types.VARCHAR);

							if (cellValue.toUpperCase().equalsIgnoreCase("NULL")) {
								pstmtInsert.setObject(j + 1, null); // Automatically maps to the column type
							} else {
								pstmtInsert.setString(j + 1, cellValue);
							}

						} else if (DateUtil.isCellDateFormatted(cell)) {
							pstmtInsert.setString(j + 1, cellValue);
						} else { // Numeric or other unhandled types
							if (j == 6 && Integer.parseInt(cellValue) > 4) {
								connection.rollback();
								isError = true;
								message = "Row-" + i + ": Option Other Than (1,2,3,4) found in Excel File";
								break;
							}
							pstmtInsert.setString(j + 1, cellValue);
						}
					}

					if (isError) {
						new MsgBox(message);
						break;
					}

					// Gather values for duplicate validation tracking
					String valBrn = dataFormatter.formatCellValue(valueRow.getCell(0, Row.CREATE_NULL_AS_BLANK));
					String valType = dataFormatter.formatCellValue(valueRow.getCell(1, Row.CREATE_NULL_AS_BLANK));
					String valCust = dataFormatter.formatCellValue(valueRow.getCell(2, Row.CREATE_NULL_AS_BLANK));
					String valRun = dataFormatter.formatCellValue(valueRow.getCell(3, Row.CREATE_NULL_AS_BLANK));
					String valDigt = dataFormatter.formatCellValue(valueRow.getCell(4, Row.CREATE_NULL_AS_BLANK));

					// Bind verification markers securely
					pstmtCheck.setString(1, valBrn);
					pstmtCheck.setString(2, valType);
					pstmtCheck.setString(3, valCust);
					pstmtCheck.setString(4, valRun);
					pstmtCheck.setString(5, valDigt);

					try (ResultSet rs_1 = pstmtCheck.executeQuery()) {
						if (rs_1.next()) {
							new MsgBox("Duplicate Record Found in Sheet.\n " + valBrn + "-" + valType + "-" + valCust
									+ "-" + valRun + "-" + valDigt);
							connection.rollback();
							return false;
						}
					}

					// Execute the parameterized insert query
					pstmtInsert.executeUpdate();

					// Batch flushing logic optimization
					if (i % 500 == 0) {
						connection.commit();
					}
				}

				if (!isError) {
					connection.commit();
					Success = true;
				}
			}

		} catch (Exception e) {
			try {
				Success = false;
				if (connection != null) {
					connection.rollback();
				}
			} catch (SQLException e1) {
				e1.printStackTrace();
			}
			System.err.println("Error in getQuery(): " + e.getMessage());
			e.printStackTrace();
		} finally {
			try {
				if (connection != null) {
					connection.setAutoCommit(true);
				}
			} catch (SQLException ex) {
				ex.printStackTrace();
			}
		}

		return Success;
	}

	/*
	 * public boolean getQuery(XSSFSheet sheet, String tblName, Connection
	 * connection) { boolean Success = false; Vector queries = new Vector();
	 * ArrayList columnList = null; ArrayList valuesList = null; String columns =
	 * ""; String values = "";
	 * 
	 * int rowCount = 0; Statement upd_statement = null; Statement chk_statement =
	 * null; ResultSet resultSet = null; boolean isError = false; String message =
	 * ""; try { upd_statement = connection.createStatement();
	 * 
	 * chk_statement = connection.createStatement(); columnList = new ArrayList();
	 * Row row = sheet.getRow(0);
	 * 
	 * columnList = this.setupClass.getColumnsList(tblName, connection);
	 * 
	 * columns = columnList.toString(); columns = columns.replace("[", " "); columns
	 * = columns.replace("]", " ");
	 * 
	 * rowCount = sheet.getLastRowNum(); DataFormatter dataFormatter = new
	 * DataFormatter();
	 * 
	 * connection.setAutoCommit(false); for (int i = 1; i <= rowCount; i++) {
	 * valuesList = new ArrayList(); StringBuffer insQuery = new
	 * StringBuffer("INSERT INTO "); insQuery.append(tblName + " (" +
	 * columns.toString() + ") VALUES ("); Row valueRow = sheet.getRow(i);
	 * 
	 * for (int j = 0; j < columnList.size(); j++) {
	 * 
	 * if (valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK).getCellType() == 1) { if
	 * (valueRow.getCell(j,
	 * Row.CREATE_NULL_AS_BLANK).getRichStringCellValue().toString()
	 * .toUpperCase().equals("NULL")) { insQuery.append("NULL");
	 * valuesList.add("NULL"); } else { insQuery.append( "'" +
	 * dataFormatter.formatCellValue(valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK))
	 * + "'"); valuesList.add( "'" +
	 * dataFormatter.formatCellValue(valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK))
	 * + "'"); } } else if (valueRow.getCell(j).getCellType() == 3) { if ((j != 5)
	 * && (j != 7)) { connection.rollback(); isError = true; message = "Row-" + i +
	 * ": Empty Field(s) found in the Excel File"; break; } insQuery.append("NULL");
	 * valuesList.add("NULL"); } else if
	 * (DateUtil.isCellDateFormatted(valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK)))
	 * { insQuery.append("'" + dataFormatter.formatCellValue(valueRow.getCell(j,
	 * Row.CREATE_NULL_AS_BLANK)) + "'"); valuesList.add("'" +
	 * dataFormatter.formatCellValue(valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK))
	 * + "'"); } else { if ((j == 6) && (Integer.parseInt(
	 * dataFormatter.formatCellValue(valueRow.getCell(j, Row.CREATE_NULL_AS_BLANK)))
	 * > 4)) { connection.rollback(); isError = true; message = "Row-" + i +
	 * ": Option Other Than (1,2,3,4) found in Excel File"; break; }
	 * insQuery.append(dataFormatter.formatCellValue(valueRow.getCell(j,
	 * Row.CREATE_NULL_AS_BLANK)));
	 * valuesList.add(dataFormatter.formatCellValue(valueRow.getCell(j,
	 * Row.CREATE_NULL_AS_BLANK))); }
	 * 
	 * System.out.println("insQuery.append() : " + insQuery.append(""));
	 * System.out.println("insQuery.append() : j-0 ----> " +
	 * dataFormatter.formatCellValue(valueRow.getCell(0,
	 * Row.CREATE_NULL_AS_BLANK)));
	 * System.out.println("insQuery.append() : j-1 ----> " +
	 * dataFormatter.formatCellValue(valueRow.getCell(1,
	 * Row.CREATE_NULL_AS_BLANK)));
	 * System.out.println("insQuery.append() : j-2 ----> " +
	 * dataFormatter.formatCellValue(valueRow.getCell(2,
	 * Row.CREATE_NULL_AS_BLANK)));
	 * System.out.println("insQuery.append() : j-3 ----> " +
	 * dataFormatter.formatCellValue(valueRow.getCell(3,
	 * Row.CREATE_NULL_AS_BLANK)));
	 * System.out.println("insQuery.append() : j-4 ----> " +
	 * dataFormatter.formatCellValue(valueRow.getCell(4,
	 * Row.CREATE_NULL_AS_BLANK))); if (j != columnList.size() - 1) {
	 * insQuery.append(","); } }
	 * 
	 * if (!isError) { insQuery.append(")");
	 * 
	 * values = valuesList.toString(); values = values.replace("[", " "); values =
	 * values.replace("]", " ");
	 * 
	 * String StrChk = "SELECT 1 FROM C2I_BRANCH_MAP_CUST_TL_STAGING_" +
	 * txt_conv.getText().trim() + " " + " WHERE CONV_BRN_CD  = " +
	 * dataFormatter.formatCellValue(valueRow.getCell(0, Row.CREATE_NULL_AS_BLANK))
	 * + " " + " AND CONV_AC_TYPE  = " +
	 * dataFormatter.formatCellValue(valueRow.getCell(1, Row.CREATE_NULL_AS_BLANK))
	 * + " " + " AND CONV_CUST_NO  = " +
	 * dataFormatter.formatCellValue(valueRow.getCell(2, Row.CREATE_NULL_AS_BLANK))
	 * + " " + " AND CONV_RUN_NO = " +
	 * dataFormatter.formatCellValue(valueRow.getCell(3, Row.CREATE_NULL_AS_BLANK))
	 * + " " + " AND CONV_CHK_DIGT  = " +
	 * dataFormatter.formatCellValue(valueRow.getCell(4, Row.CREATE_NULL_AS_BLANK))
	 * + " " + " ";
	 * 
	 * System.out.println("insQuery.toString() : StrChk : " + StrChk);
	 * 
	 * ResultSet rs_1 = chk_statement.executeQuery(StrChk);
	 * 
	 * if (rs_1.next()) { new MsgBox("Duplicate Record Found in Sheet.\n" + " " +
	 * dataFormatter.formatCellValue(valueRow.getCell(0, Row.CREATE_NULL_AS_BLANK))
	 * + "-" + " " + dataFormatter.formatCellValue(valueRow.getCell(1,
	 * Row.CREATE_NULL_AS_BLANK)) + "-" + " " +
	 * dataFormatter.formatCellValue(valueRow.getCell(2, Row.CREATE_NULL_AS_BLANK))
	 * + "-" + " " + dataFormatter.formatCellValue(valueRow.getCell(3,
	 * Row.CREATE_NULL_AS_BLANK)) + "-" + " " +
	 * dataFormatter.formatCellValue(valueRow.getCell(4, Row.CREATE_NULL_AS_BLANK))
	 * + " "); return false; }
	 * 
	 * System.out.println("insQuery.toString() : " + insQuery.toString());
	 * 
	 * upd_statement.executeUpdate(insQuery.toString());
	 * 
	 * if (i % 500 == 0) { connection.setAutoCommit(true);
	 * connection.setAutoCommit(false); } } else { new MsgBox(message); break; }
	 * 
	 * }
	 * 
	 * connection.setAutoCommit(true); Success = true;
	 * 
	 * if (upd_statement != null) upd_statement.close(); } catch (Exception e) { try
	 * { Success = false; connection.rollback(); if (upd_statement != null)
	 * upd_statement.close(); } catch (SQLException e1) { e1.printStackTrace(); }
	 * System.out.println("Error in getQuery(): " + e.getMessage());
	 * e.printStackTrace(); }
	 * 
	 * return Success; }
	 */
}